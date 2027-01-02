use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use bytes::Bytes;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader as XmlReader;
use regex::Regex;
use rust_xlsxwriter::Workbook;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use uuid::Uuid;

use super::csv::{write_csv, CsvLayout};
use crate::components::core_steps::select_json_path;
use crate::components::postgres::{run_postgres_query, PostgresQueryParams};
use crate::settings::settings;
use crate::http_guard::{
    error_evidence_of_http_guard_error, error_evidence_of_http_status, guarded_fetch_in_scope,
    parse_retry_after_ms, EffectWitness, HttpGuardError, HttpGuardOptions, HttpWriteGuard,
};

// ── Component IDs & live versions ────────────────────────────────────────────

pub const CREATE_FILE_ID: &str = "kineticflux.create_file";
pub const RECORD_ARTIFACT_ID: &str = "kineticflux.record_artifact";
pub const FILE_DOWNLOAD_ID: &str = "core.file-download";
pub const FILE_UPLOAD_ID: &str = "core.file-upload";
pub const XML_PARSE_ID: &str = "core.xml-parse";
pub const API_POLLER_ID: &str = "core.api-poller";
pub const VECTOR_SEARCH_ID: &str = "core.vector-search";

pub const FILE_HANDLE_MAX_BYTES: usize = 50 * 1024 * 1024;
pub const MIN_ARTIFACT_EXPIRY_SECONDS: i64 = 1;
pub const MAX_ARTIFACT_EXPIRY_SECONDS: i64 = 2_592_000; // 30 days (matches @kineticflux/shared-dto)

const CSV_MAX_ROWS: usize = 100_000;
const CSV_MAX_BYTES: usize = 50 * 1024 * 1024;
const JSON_MAX_ELEMENTS: usize = 1_000_000;
const JSON_MAX_BYTES: usize = 256 * 1024 * 1024;
const XML_MAX_ELEMENTS: usize = 1_000_000;
const XML_MAX_BYTES: usize = 256 * 1024 * 1024;
const XLSX_MAX_ROWS: usize = 100_000;
const XLSX_MAX_COLS: usize = 256;
const XLSX_MAX_BYTES: usize = 50 * 1024 * 1024;
const MAX_CELLS: usize = 10_000_000;

const XML_PARSE_MAX_INPUT_BYTES: usize = 25 * 1024 * 1024;
const XML_PARSE_MAX_OUTPUT_BYTES: usize = 10 * 1024 * 1024;

const UPLOAD_RESPONSE_BODY_CAP_BYTES: usize = 64 * 1024;
const POLLER_MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const POLLER_MAX_STEP_WAIT_MS: u64 = 15 * 60 * 1000;
const POLLER_MAX_INTERVAL_MS: u64 = 60_000;
const POLLER_MAX_ATTEMPTS: usize = 60;
const POLLER_DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;

const PGVECTOR_UPSERT_CAP: usize = 1_000;
const IN_MEMORY_IDLE_TTL: Duration = Duration::from_secs(60 * 60);

pub fn is_r2a_step(component_id: &str) -> bool {
    matches!(
        component_id,
        CREATE_FILE_ID
            | RECORD_ARTIFACT_ID
            | FILE_DOWNLOAD_ID
            | FILE_UPLOAD_ID
            | XML_PARSE_ID
            | API_POLLER_ID
            | VECTOR_SEARCH_ID
    )
}

pub const R2A_STEP_VERSIONS: &[(&str, u32)] = &[
    (CREATE_FILE_ID, 3),
    (RECORD_ARTIFACT_ID, 2),
    (FILE_DOWNLOAD_ID, 5),
    (FILE_UPLOAD_ID, 7),
    (XML_PARSE_ID, 4),
    (API_POLLER_ID, 7),
    (VECTOR_SEARCH_ID, 3),
];

pub fn all_versions() -> &'static [(&'static str, u32)] {
    R2A_STEP_VERSIONS
}

pub fn component_version(component_id: &str) -> Option<u32> {
    match component_id {
        CREATE_FILE_ID => Some(3),
        RECORD_ARTIFACT_ID => Some(2),
        FILE_DOWNLOAD_ID => Some(5),
        FILE_UPLOAD_ID => Some(7),
        XML_PARSE_ID => Some(4),
        API_POLLER_ID => Some(7),
        VECTOR_SEARCH_ID => Some(3),
        _ => None,
    }
}

pub fn r2a_repeat_safety(component_id: &str, inputs: &Value) -> &'static str {
    match component_id {
        CREATE_FILE_ID => "idempotent",
        RECORD_ARTIFACT_ID => "idempotent",
        FILE_DOWNLOAD_ID => "read-only",
        XML_PARSE_ID => "read-only",
        FILE_UPLOAD_ID => {
            let m = inputs
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("POST")
                .to_ascii_uppercase();
            if m == "PUT" {
                "idempotent"
            } else {
                "unsafe"
            }
        }
        API_POLLER_ID => {
            let m = inputs
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            if m == "GET" {
                "read-only"
            } else {
                "unsafe"
            }
        }
        VECTOR_SEARCH_ID => {
            let op = inputs.get("operation").and_then(Value::as_str).unwrap_or("query");
            if op == "query" {
                return "read-only";
            }
            let all_have_ids = inputs
                .get("documents")
                .and_then(Value::as_array)
                .is_some_and(|docs| {
                    docs.iter()
                        .all(|d| d.get("id").and_then(Value::as_str).is_some_and(|s| !s.is_empty()))
                });
            if all_have_ids {
                "idempotent"
            } else {
                "unsafe"
            }
        }
        _ => "unsafe",
    }
}

// ── ArtifactStore trait & record entry ───────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactWriteMeta {
    pub mime_type: String,
    pub filename: String,
    pub flow_run_id: String,
    pub vertex_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactWriteResult {
    pub destination_ref: Value,
    pub size_bytes: u64,
    pub checksum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordedArtifact {
    pub placeholder_id: String,
    pub vertex_id: String,
    pub destination_kind: String,
    pub destination_ref: Value,
    pub destination: Value,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub checksum: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

#[async_trait]
pub trait ArtifactStore: Send + Sync {
    async fn write(
        &self,
        destination: &Value,
        bytes: &[u8],
        meta: &ArtifactWriteMeta,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<ArtifactWriteResult, String>;

    fn is_noop(&self) -> bool {
        false
    }
}

pub struct NoopArtifactStore;

#[async_trait]
impl ArtifactStore for NoopArtifactStore {
    async fn write(
        &self,
        _destination: &Value,
        _bytes: &[u8],
        _meta: &ArtifactWriteMeta,
        _cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<ArtifactWriteResult, String> {
        Err("RecordArtifact: artifactStore not available — ensure the worker is configured for artifact storage.".to_string())
    }

    fn is_noop(&self) -> bool {
        true
    }
}

/// Simple in-memory `ArtifactStore` useful for tests and embedded runs.
#[derive(Clone, Default)]
pub struct MemoryArtifactStore {
    pub items: Arc<Mutex<Vec<(Value, Vec<u8>, ArtifactWriteMeta, String)>>>,
}

#[async_trait]
impl ArtifactStore for MemoryArtifactStore {
    async fn write(
        &self,
        destination: &Value,
        bytes: &[u8],
        meta: &ArtifactWriteMeta,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<ArtifactWriteResult, String> {
        if cancel_rx.is_some_and(|rx| *rx.borrow()) {
            return Err("RecordArtifact cancelled: run aborted".to_string());
        }
        let checksum = hex::encode(Sha256::digest(bytes));
        self.items
            .lock()
            .expect("memory artifact store lock")
            .push((destination.clone(), bytes.to_vec(), meta.clone(), checksum.clone()));
        Ok(ArtifactWriteResult {
            destination_ref: json!({
                "bucketKey": destination.get("bucketKey").cloned().unwrap_or(Value::Null),
                "connectorInstanceId": destination.get("connectorInstanceId").cloned().unwrap_or(Value::Null),
            }),
            size_bytes: bytes.len() as u64,
            checksum,
        })
    }
}

// ── Step execution context & error ───────────────────────────────────────────

pub struct R2aStepContext<'a> {
    pub flow_run_id: &'a str,
    pub organization_id: &'a str,
    pub vertex_id: &'a str,
    pub creds: &'a HashMap<String, HashMap<String, String>>,
    pub witness: &'a EffectWitness,
    pub allow_insecure_http: bool,
    pub allow_private_ips: bool,
    pub extra_ca_cert_der: Option<&'a [u8]>,
    pub cancel_rx: Option<watch::Receiver<bool>>,
    pub artifact_store: Option<&'a Arc<dyn ArtifactStore>>,
    pub recorded_artifacts: Option<&'a Arc<Mutex<Vec<RecordedArtifact>>>>,
    pub write_guard: Option<&'a Arc<dyn crate::runtime_services::WriteGuard>>,
    pub credential_resolver: Option<&'a Arc<dyn crate::runtime_services::CredentialResolver>>,
    pub effect_scope: Option<&'a Arc<crate::repeat_safety::EffectScope>>,
    pub test_endpoint_overrides: Option<&'a crate::engine::TestEndpointOverrides>,
}

#[derive(Debug, Clone)]
pub struct R2aStepError {
    pub code: Option<&'static str>,
    pub message: String,
    pub retryable: bool,
    pub cancelled: bool,
    pub retry_after_ms: Option<u64>,
    pub taken_over: bool,
    pub evidence: crate::repeat_safety::ErrorEvidence,
}

impl From<crate::runtime_services::CredentialError> for R2aStepError {
    fn from(e: crate::runtime_services::CredentialError) -> Self {
        Self { retryable: e.may_pass, evidence: e.evidence(), ..Self::plain(e.message) }
    }
}

impl R2aStepError {
    fn plain(msg: impl Into<String>) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable: false,
            cancelled: false,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence::default(),
        }
    }

    fn taken_over() -> Self {
        Self {
            code: None,
            message: "another worker has taken over this run".to_string(),
            retryable: false,
            cancelled: false,
            retry_after_ms: None,
            taken_over: true,
            evidence: crate::repeat_safety::ErrorEvidence {
                proven_not_applied: true,
                ..Default::default()
            },
        }
    }

    #[allow(dead_code)]
    fn retryable(msg: impl Into<String>, retry_after_ms: Option<u64>) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable: true,
            cancelled: false,
            retry_after_ms,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence {
                is_transient_transport: true,
                ..Default::default()
            },
        }
    }

    fn http_guard(err: &HttpGuardError, msg: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable,
            cancelled: matches!(err, HttpGuardError::Cancelled),
            retry_after_ms: None,
            taken_over: matches!(err, HttpGuardError::TakenOver),
            evidence: error_evidence_of_http_guard_error(err),
        }
    }

    fn http_status(
        status: u16,
        msg: impl Into<String>,
        retry_after_ms: Option<u64>,
        retryable: bool,
    ) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable,
            cancelled: false,
            retry_after_ms,
            taken_over: false,
            evidence: error_evidence_of_http_status(status),
        }
    }

    fn cancelled(msg: impl Into<String>) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable: false,
            cancelled: true,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence::default(),
        }
    }

    fn with_code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }

    fn with_input_refused(mut self) -> Self {
        self.evidence.input_refused = true;
        self
    }
}

// ── Shared helpers: FileHandle, file names, CSV cells, XML ────

pub fn encode_file_handle(bytes: &[u8], filename: &str, mime_type: &str) -> Value {
    json!({
        "handleType": "file",
        "bytes": B64_STD.encode(bytes),
        "filename": filename,
        "mimeType": mime_type,
        "sizeBytes": bytes.len(),
    })
}

pub struct DecodedFileHandle {
    pub bytes: Vec<u8>,
    pub filename: String,
    pub mime_type: String,
    pub declared_size: usize,
}

pub fn decode_file_handle(v: &Value) -> Result<DecodedFileHandle, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "file must be a FileHandle object".to_string())?;
    if obj.get("handleType").and_then(Value::as_str) != Some("file") {
        return Err("file.handleType must be 'file'".to_string());
    }
    let filename = obj
        .get("filename")
        .and_then(Value::as_str)
        .ok_or_else(|| "file.filename must be a string".to_string())?
        .to_string();
    let mime_type = obj
        .get("mimeType")
        .and_then(Value::as_str)
        .ok_or_else(|| "file.mimeType must be a string".to_string())?
        .to_string();
    let declared_size = obj
        .get("sizeBytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| "file.sizeBytes must be a number".to_string())? as usize;
    let bytes = match obj.get("bytes") {
        Some(Value::String(s)) => B64_STD
            .decode(s)
            .map_err(|e| format!("file.bytes invalid base64: {e}"))?,
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let b = item
                    .as_u64()
                    .filter(|&n| n <= 255)
                    .ok_or_else(|| "file.bytes array must contain byte integers 0..=255".to_string())?;
                out.push(b as u8);
            }
            out
        }
        Some(Value::Object(m))
            if m.len() == 1 && m.get("$bytes").is_some_and(Value::is_string) =>
        {
            let s = m.get("$bytes").and_then(Value::as_str).unwrap_or("");
            B64_STD
                .decode(s)
                .map_err(|e| format!("file.bytes.$bytes invalid base64: {e}"))?
        }
        Some(Value::Object(m)) if m.get("type").and_then(Value::as_str) == Some("Buffer") => {
            let arr = m
                .get("data")
                .and_then(Value::as_array)
                .ok_or_else(|| "file.bytes Buffer missing data array".to_string())?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(
                    item.as_u64()
                        .filter(|&n| n <= 255)
                        .ok_or_else(|| "file.bytes Buffer data must be bytes".to_string())? as u8,
                );
            }
            out
        }
        _ => return Err("file.bytes must be base64 string or byte array".to_string()),
    };
    Ok(DecodedFileHandle {
        bytes,
        filename,
        mime_type,
        declared_size,
    })
}

/// Exact port of `runner/src/components/shared/file-serializers/sanitizeFilename.ts`.
pub fn sanitize_filename(raw: &str, fallback: &str) -> String {
    let mut name = raw.replace("..", "");
    name = name.replace(['/', '\\', '\0'], "");
    let trimmed_dots = name.trim_start_matches('.').trim();
    if trimmed_dots.is_empty() {
        fallback.to_string()
    } else {
        trimmed_dots.to_string()
    }
}

/// Exact port of `sanitizeDerivedFilename` from `file-download.component.ts`.
fn sanitize_derived_filename(candidate: &str) -> Option<String> {
    let cleaned: String = candidate
        .chars()
        .filter(|&c| {
            let code = c as u32;
            code >= 0x20 && code != 0x7F
        })
        .collect();
    let last = cleaned.rsplit(['/', '\\']).next()?.trim();
    if last.is_empty() || last == "." || last == ".." {
        return None;
    }
    Some(last.to_string())
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn extract_filename_from_content_disposition(header: &str) -> Option<String> {
    static EXT_RE: OnceLock<Regex> = OnceLock::new();
    static QUOTED_RE: OnceLock<Regex> = OnceLock::new();
    static UNQUOTED_RE: OnceLock<Regex> = OnceLock::new();

    let ext_re = EXT_RE.get_or_init(|| Regex::new(r"(?i)filename\*\s*=\s*UTF-8''([^\s;]+)").unwrap());
    if let Some(cap) = ext_re.captures(header) {
        if let Some(decoded) = percent_decode_utf8(&cap[1]) {
            if let Some(safe) = sanitize_derived_filename(&decoded) {
                return Some(safe);
            }
        }
    }
    let quoted_re = QUOTED_RE.get_or_init(|| Regex::new(r#"(?i)filename\s*=\s*"([^"]+)""#).unwrap());
    if let Some(cap) = quoted_re.captures(header) {
        if let Some(safe) = sanitize_derived_filename(&cap[1]) {
            return Some(safe);
        }
    }
    let unquoted_re =
        UNQUOTED_RE.get_or_init(|| Regex::new(r#"(?i)filename\s*=\s*([^"\s;]+)"#).unwrap());
    if let Some(cap) = unquoted_re.captures(header) {
        return sanitize_derived_filename(&cap[1]);
    }
    None
}

fn extract_filename_from_url(raw_url: &str) -> Option<String> {
    let parsed = url::Url::parse(raw_url).ok()?;
    let seg = parsed.path().rsplit('/').next()?;
    sanitize_derived_filename(seg)
}

/// Keep a cell from being read as a formula: prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
fn neutralize_csv_cell_str(s: &str) -> String {
    if let Some(first) = s.chars().next() {
        if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r') {
            return format!("'{s}");
        }
    }
    s.to_string()
}

/// Format a JSON value using JS `JSON.stringify` semantics:
/// - ECMA-262 array-index key order (`"0"`, `"1"`, ... numerically ascending, then remaining keys in insertion order)
/// - `ryu_js` number formatting (`1e19..1e21` written in full, `-0` -> `0`, `1.0` -> `1`)
fn is_js_array_index(key: &str) -> Option<u32> {
    if key.is_empty() {
        return None;
    }
    if key == "0" {
        return Some(0);
    }
    if key.starts_with('0') || !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx: u32 = key.parse().ok()?;
    if idx == u32::MAX {
        return None;
    }
    Some(idx)
}

fn js_ordered_entries(map: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut indices: Vec<(u32, &String, &Value)> = Vec::new();
    let mut others: Vec<(&String, &Value)> = Vec::new();
    for (k, v) in map {
        if let Some(i) = is_js_array_index(k) {
            indices.push((i, k, v));
        } else {
            others.push((k, v));
        }
    }
    indices.sort_by_key(|(i, _, _)| *i);
    let mut out = Vec::with_capacity(map.len());
    for (_, k, v) in indices {
        out.push((k, v));
    }
    out.extend(others);
    out
}

fn format_js_number(n: &serde_json::Number) -> String {
    if let Some(f) = n.as_f64() {
        if f == 0.0 {
            return "0".to_string();
        }
        let mut buf = ryu_js::Buffer::new();
        return buf.format(f).to_string();
    }
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    n.to_string()
}

fn write_js_json(v: &Value, indent: Option<usize>, depth: usize, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&format_js_number(n)),
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()));
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Some(sp) = indent {
                    out.push('\n');
                    for _ in 0..sp * (depth + 1) {
                        out.push(' ');
                    }
                }
                write_js_json(item, indent, depth + 1, out);
            }
            if let Some(sp) = indent {
                out.push('\n');
                for _ in 0..sp * depth {
                    out.push(' ');
                }
            }
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            let entries = js_ordered_entries(map);
            for (i, (k, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Some(sp) = indent {
                    out.push('\n');
                    for _ in 0..sp * (depth + 1) {
                        out.push(' ');
                    }
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                if indent.is_some() {
                    out.push(' ');
                }
                write_js_json(val, indent, depth + 1, out);
            }
            if let Some(sp) = indent {
                out.push('\n');
                for _ in 0..sp * depth {
                    out.push(' ');
                }
            }
            out.push('}');
        }
    }
}

pub(super) fn to_js_json_compact(v: &Value) -> String {
    let mut out = String::new();
    write_js_json(v, None, 0, &mut out);
    out
}

fn neutralize_csv_value(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(neutralize_csv_cell_str(s)),
        Value::Object(_) | Value::Array(_) => {
            let s = to_js_json_compact(v);
            Value::String(neutralize_csv_cell_str(&s))
        }
        other => other.clone(),
    }
}

/// Exact port of `sanitizeXmlName` from `xmlSerializer.ts`.
/// Conservative XML nesting caps so that no document exhausts the stack.
const MAX_XML_PARSE_DEPTH: usize = 512;
const MAX_XML_BUILD_DEPTH: usize = 100;
const MAX_COMPARE_DEPTH: usize = 128;

fn is_plain_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

fn safe_xml_tag_name(key: &str) -> String {
    let (mark, name) = if let Some(rest) = key.strip_prefix('?') {
        ("?", rest)
    } else {
        ("", key)
    };
    if is_plain_xml_name(name) {
        key.to_string()
    } else {
        format!("{mark}{}", sanitize_xml_name(name))
    }
}

fn format_xml_number(n: &serde_json::Number) -> String {
    if let Some(f) = n.as_f64() {
        if f == 0.0 && f.is_sign_negative() {
            return "-0".to_string();
        }
    }
    format_js_number(n)
}

pub fn sanitize_xml_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if !out
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        out.insert(0, '_');
    }
    out
}

async fn resolve_poke_http_headers(
    ctx: &R2aStepContext<'_>,
    component_name: &str,
    conn_id: &str,
    extra_headers: Option<&Map<String, Value>>,
) -> Result<(HashMap<String, String>, HashMap<String, String>), R2aStepError> {
    let (_, auth_headers, _) = crate::generic_http_auth::resolve_generic_http_envelope(
        ctx.credential_resolver,
        ctx.creds,
        ctx.flow_run_id,
        component_name,
        conn_id,
        false,
    )
    .await?;
    let merged = crate::generic_http_auth::overlay_extra_headers(&auth_headers, extra_headers);
    let cred_headers = merged.clone();
    Ok((merged, cred_headers))
}

fn extract_retry_after_ms(headers: &HashMap<String, String>) -> Option<u64> {
    parse_retry_after_ms(headers)
}

pub(crate) fn req_str<'a>(inputs: &'a Value, field: &str) -> Result<&'a str, R2aStepError> {
    inputs
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| R2aStepError::plain(format!("{field} must be a string")))
}

/// Optional string matching Zod `z.string().optional()`: absent key => `Ok(None)`,
/// explicit `null` or non-string => `Err`.
pub(crate) fn opt_str<'a>(inputs: &'a Value, field: &str) -> Result<Option<&'a str>, R2aStepError> {
    match inputs.get(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(R2aStepError::plain(format!("{field} must be a string"))),
    }
}

pub(crate) fn opt_bool(inputs: &Value, field: &str) -> Result<Option<bool>, R2aStepError> {
    match inputs.get(field) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(R2aStepError::plain(format!("{field} must be a boolean"))),
    }
}

pub(crate) fn opt_obj<'a>(
    inputs: &'a Value,
    field: &str,
) -> Result<Option<&'a Map<String, Value>>, R2aStepError> {
    match inputs.get(field) {
        None => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m)),
        Some(_) => Err(R2aStepError::plain(format!("{field} must be an object"))),
    }
}

pub(crate) fn opt_str_map<'a>(
    inputs: &'a Value,
    field: &str,
) -> Result<Option<&'a Map<String, Value>>, R2aStepError> {
    let Some(map) = opt_obj(inputs, field)? else {
        return Ok(None);
    };
    for (k, v) in map {
        if !v.is_string() {
            return Err(R2aStepError::plain(format!("{field}.{k} must be a string")));
        }
    }
    Ok(Some(map))
}

pub(crate) fn opt_str_array(inputs: &Value, field: &str) -> Result<Option<Vec<String>>, R2aStepError> {
    match inputs.get(field) {
        None => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| R2aStepError::plain(format!("{field}[{i}] must be a string")))?;
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
        Some(_) => Err(R2aStepError::plain(format!("{field} must be an array of strings"))),
    }
}

pub(crate) fn opt_int_in_range(
    inputs: &Value,
    field: &str,
    min: i64,
    max: i64,
) -> Result<Option<i64>, R2aStepError> {
    let Some(v) = inputs.get(field) else {
        return Ok(None);
    };
    // Match Zod `z.number().int()`: reject explicit null, floats (1.5), strings, booleans.
    let n = v
        .as_i64()
        .ok_or_else(|| R2aStepError::plain(format!("{field} must be an integer in [{min}, {max}]")))?;
    if n < min || n > max {
        return Err(R2aStepError::plain(format!(
            "{field} must be an integer in [{min}, {max}] (got {n})"
        )));
    }
    Ok(Some(n))
}

pub(crate) fn validate_url_syntax(raw: &str, field: &str) -> Result<(), R2aStepError> {
    url::Url::parse(raw)
        .map(|_| ())
        .map_err(|_| R2aStepError::plain(format!("{field} must be a valid URL")))
}

fn require_int_in_range(
    inputs: &Value,
    field: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, R2aStepError> {
    let Some(v) = inputs.get(field) else {
        return Ok(default);
    };
    let Some(n) = v.as_u64() else {
        return Err(R2aStepError::plain(format!(
            "{field} must be an integer in [{min}, {max}]"
        )));
    };
    if n < min || n > max {
        return Err(R2aStepError::plain(format!(
            "{field} must be an integer in [{min}, {max}] (got {n})"
        )));
    }
    Ok(n)
}

// ── 1. kineticflux.create_file (v3) ──────────────────────────────────────────

pub fn run_create_file(inputs: &Value) -> Result<Value, R2aStepError> {
    let format = inputs
        .get("format")
        .and_then(Value::as_str)
        .ok_or_else(|| R2aStepError::plain("format must be one of csv, json, xml, xlsx"))?;
    let data = inputs.get("data").cloned().unwrap_or(Value::Null);
    let fallback = format!("file-{}", chrono::Utc::now().timestamp_millis());
    let raw_name = opt_str(inputs, "filename")?.unwrap_or(&fallback);
    let base_name = sanitize_filename(raw_name, &fallback);

    let (bytes, ext, mime_type) = match format {
        "csv" => (serialize_csv(&data)?, ".csv", "text/csv"),
        "json" => (serialize_json(&data)?, ".json", "application/json"),
        "xml" => (serialize_xml(&data)?, ".xml", "application/xml"),
        "xlsx" => (
            serialize_xlsx(&data)?,
            ".xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
        other => {
            let _ = other;
            return Err(R2aStepError::plain(
                "format: Invalid option: expected one of \"csv\"|\"json\"|\"xml\"|\"xlsx\"",
            )
            .with_input_refused());
        }
    };

    if bytes.len() > FILE_HANDLE_MAX_BYTES {
        return Err(R2aStepError::plain(format!(
            "CreateFile: output size {} bytes exceeds {} byte cap (use artifact storage for larger files)",
            bytes.len(),
            FILE_HANDLE_MAX_BYTES
        )));
    }

    let filename = format!("{base_name}{ext}");
    Ok(json!({ "file": encode_file_handle(&bytes, &filename, mime_type) }))
}

struct SafeTable {
    header: Option<Vec<String>>,
    rows: Vec<Vec<Value>>,
}

fn build_safe_table(data: &Value) -> (Vec<Value>, SafeTable) {
    let items: Vec<Value> = match data {
        Value::Array(arr) => arr.clone(),
        other => vec![other.clone()],
    };
    let mut keys: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut has_obj = false;
    for row in &items {
        if let Value::Object(m) = row {
            has_obj = true;
            for (k, _) in js_ordered_entries(m) {
                if seen.insert(k.clone()) {
                    keys.push(k.clone());
                }
            }
        }
    }
    if !has_obj || keys.is_empty() {
        // Build rows (pad non-object rows to column width when header exists, matching Papa.unparse).
    let rows = items
            .iter()
            .map(|r| match r {
                Value::Array(a) => a.iter().map(neutralize_csv_value).collect(),
                Value::Object(_) => Vec::new(),
                other => vec![neutralize_csv_value(other)],
            })
            .collect();
        return (items, SafeTable { header: None, rows });
    }
    let header: Vec<String> = keys.iter().map(|k| neutralize_csv_cell_str(k)).collect();
    // Build rows (pad non-object rows to column width when header exists, matching Papa.unparse).
    let rows = items
        .iter()
        .map(|r| match r {
            Value::Object(m) => keys
                .iter()
                .map(|k| m.get(k).map(neutralize_csv_value).unwrap_or(Value::Null))
                .collect(),
            // Pad non-object rows to full column width (matches Papa.unparse({ fields, data: [[v]] })).
            other => {
                let mut v = Vec::with_capacity(keys.len());
                v.push(neutralize_csv_value(other));
                v.resize(keys.len(), Value::Null);
                v
            }
        })
        .collect();
    (
        items,
        SafeTable {
            header: Some(header),
            rows,
        },
    )
}

fn serialize_csv(data: &Value) -> Result<Vec<u8>, R2aStepError> {
    let rows = data.as_array().map_or(std::slice::from_ref(data), Vec::as_slice);
    if rows.len() > CSV_MAX_ROWS {
        return Err(R2aStepError::plain(format!("CSV serializer: row count {} exceeds limit {CSV_MAX_ROWS}", rows.len())));
    }
    let layout = CsvLayout { delimiter: ",", quote: "\"", header: true, max_bytes: CSV_MAX_BYTES };
    let text = write_csv(rows, &layout).map_err(|what| R2aStepError::plain(format!("CSV serializer: {what} exceed limit {CSV_MAX_BYTES}")))?;
    Ok(text.into_bytes())
}

fn check_json_depth(v: &Value, max_depth: usize) -> Result<(), R2aStepError> {
    let mut stack: Vec<(&Value, usize)> = vec![(v, 0)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(R2aStepError::plain(format!(
                "Input exceeds maximum nesting depth ({max_depth})"
            )));
        }
        match cur {
            Value::Array(a) => {
                for item in a {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(m) => {
                for val in m.values() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn serialize_json(data: &Value) -> Result<Vec<u8>, R2aStepError> {
    check_json_depth(data, MAX_COMPARE_DEPTH)?;
    if let Value::Array(arr) = data {
        if arr.len() > JSON_MAX_ELEMENTS {
            return Err(R2aStepError::plain(format!(
                "JSON serializer: element count {} exceeds limit {JSON_MAX_ELEMENTS}",
                arr.len()
            )));
        }
    }
    let mut out = String::new();
    write_js_json(data, Some(2), 0, &mut out);
    if out.len() > JSON_MAX_BYTES {
        return Err(R2aStepError::plain(format!(
            "JSON serializer: serialized size {} exceeds limit {JSON_MAX_BYTES}",
            out.len()
        )));
    }
    Ok(out.into_bytes())
}

fn xml_escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn write_xml_value(
    tag: &str,
    val: &Value,
    indent: usize,
    attr_prefix: Option<&str>,
    text_node_name: &str,
    suppress_empty_node: bool,
    out: &mut String,
) -> Result<(), R2aStepError> {
    if indent > MAX_XML_BUILD_DEPTH {
        return Err(R2aStepError::plain(format!(
            "XML build failed: maximum nesting depth ({MAX_XML_BUILD_DEPTH}) exceeded"
        )));
    }
    let safe_tag = safe_xml_tag_name(tag);
    let pad = "  ".repeat(indent);
    // Processing instructions / declarations (`?xml`, `?foo`).
    if safe_tag.starts_with('?') {
        let mut attr_str = String::new();
        if let Value::Object(map) = val {
            for (k, v) in js_ordered_entries(map) {
                if let Some(prefix) = attr_prefix {
                    if let Some(an) = k.strip_prefix(prefix) {
                        if !v.is_object() && !v.is_array() && !v.is_null() {
                            let s = match v {
                                Value::String(s) => s.clone(),
                                Value::Number(n) => format_xml_number(n),
                                other => other.to_string(),
                            };
                            attr_str.push_str(&format!(" {}=\"{}\"", safe_xml_tag_name(an), xml_escape_text(&s)));
                        }
                    }
                }
            }
        }
        out.push_str(&format!("{pad}<{safe_tag}{attr_str}?>\n"));
        return Ok(());
    }

    match val {
        Value::Null => {
            out.push_str(&format!("{pad}<{safe_tag}/>\n"));
        }
        Value::Bool(b) => {
            out.push_str(&format!("{pad}<{safe_tag}>{b}</{safe_tag}>\n"));
        }
        Value::Number(n) => {
            out.push_str(&format!("{pad}<{safe_tag}>{}</{safe_tag}>\n", format_xml_number(n)));
        }
        Value::String(s) => {
            if s.is_empty() {
                if suppress_empty_node {
                    out.push_str(&format!("{pad}<{safe_tag}/>\n"));
                } else {
                    out.push_str(&format!("{pad}<{safe_tag}></{safe_tag}>\n"));
                }
            } else {
                out.push_str(&format!(
                    "{pad}<{safe_tag}>{}</{safe_tag}>\n",
                    xml_escape_text(s)
                ));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if let Value::Array(inner) = item {
                    if inner.is_empty() {
                        if suppress_empty_node {
                            out.push_str(&format!("{pad}<{safe_tag}/>\n"));
                        } else {
                            out.push_str(&format!("{pad}<{safe_tag}></{safe_tag}>\n"));
                        }
                    } else {
                        let mut inner_buf = String::new();
                        for (i, sub) in inner.iter().enumerate() {
                            write_xml_value(
                                &format!("{i}"),
                                sub,
                                indent + 1,
                                attr_prefix,
                                text_node_name,
                                suppress_empty_node,
                                &mut inner_buf,
                            )?;
                        }
                        if inner_buf.is_empty() {
                            if suppress_empty_node {
                                out.push_str(&format!("{pad}<{safe_tag}/>\n"));
                            } else {
                                out.push_str(&format!("{pad}<{safe_tag}></{safe_tag}>\n"));
                            }
                        } else {
                            out.push_str(&format!("{pad}<{safe_tag}>\n{inner_buf}{pad}</{safe_tag}>\n"));
                        }
                    }
                } else {
                    write_xml_value(
                        tag,
                        item,
                        indent,
                        attr_prefix,
                        text_node_name,
                        suppress_empty_node,
                        out,
                    )?;
                }
            }
        }
        Value::Object(map) => {
            let mut attrs = Vec::new();
            enum ChildOrText<'a> {
                Child(&'a String, &'a Value),
                Text(String),
            }
            let mut items = Vec::new();
            for (k, v) in js_ordered_entries(map) {
                if let Some(prefix) = attr_prefix {
                    if let Some(attr_name) = k.strip_prefix(prefix) {
                        if v.is_null() {
                            continue;
                        }
                        if !v.is_object() && !v.is_array() {
                            let s = match v {
                                Value::String(s) => s.clone(),
                                Value::Number(n) => format_xml_number(n),
                                Value::Bool(true) => {
                                    attrs.push((safe_xml_tag_name(attr_name), None));
                                    continue;
                                }
                                other => other.to_string(),
                            };
                            attrs.push((safe_xml_tag_name(attr_name), Some(s)));
                            continue;
                        }
                    }
                }
                if k == text_node_name && !v.is_object() && !v.is_array() {
                    if !v.is_null() {
                        let t = match v {
                            Value::String(s) => s.clone(),
                            Value::Number(n) => format_xml_number(n),
                            other => other.to_string(),
                        };
                        if !t.is_empty() {
                            items.push(ChildOrText::Text(t));
                        }
                    }
                    continue;
                }
                // Empty arrays emit no child tag in fast-xml-parser XMLBuilder.
                if let Value::Array(arr) = v {
                    if arr.is_empty() {
                        continue;
                    }
                }
                items.push(ChildOrText::Child(k, v));
            }
            let attr_str = if attrs.is_empty() {
                String::new()
            } else {
                attrs
                    .into_iter()
                    .map(|(k, v)| match v {
                        Some(val) => format!(" {k}=\"{}\"", xml_escape_text(&val)),
                        None => format!(" {k}"),
                    })
                    .collect::<String>()
            };
            let has_child = items.iter().any(|it| matches!(it, ChildOrText::Child(_, _)));
            if !has_child {
                let mut text_joined = String::new();
                for it in items {
                    if let ChildOrText::Text(t) = it {
                        text_joined.push_str(&t);
                    }
                }
                if !text_joined.is_empty() {
                    out.push_str(&format!(
                        "{pad}<{safe_tag}{attr_str}>{}</{safe_tag}>\n",
                        xml_escape_text(&text_joined)
                    ));
                } else if suppress_empty_node {
                    out.push_str(&format!("{pad}<{safe_tag}{attr_str}/>\n"));
                } else {
                    out.push_str(&format!("{pad}<{safe_tag}{attr_str}></{safe_tag}>\n"));
                }
            } else {
                out.push_str(&format!("{pad}<{safe_tag}{attr_str}>\n"));
                for it in items {
                    match it {
                        ChildOrText::Child(ck, cv) => {
                            write_xml_value(
                                ck,
                                cv,
                                indent + 1,
                                attr_prefix,
                                text_node_name,
                                suppress_empty_node,
                                out,
                            )?;
                        }
                        ChildOrText::Text(t) => {
                            // fast-xml-parser emits #text at column 0 in object key order.
                            out.push_str(&xml_escape_text(&t));
                        }
                    }
                }
                out.push_str(&format!("{pad}</{safe_tag}>\n"));
            }
        }
    }
    Ok(())
}

fn serialize_xml(data: &Value) -> Result<Vec<u8>, R2aStepError> {
    let mut out = String::new();
    match data {
        Value::Array(arr) => {
            if arr.len() > XML_MAX_ELEMENTS {
                return Err(R2aStepError::plain(format!(
                    "XML serializer: element count {} exceeds limit {XML_MAX_ELEMENTS}",
                    arr.len()
                )));
            }
            if arr.is_empty() {
                out.push_str("<root/>\n");
            } else {
                let mut root_obj = Map::new();
                root_obj.insert("item".to_string(), Value::Array(arr.clone()));
                write_xml_value("root", &Value::Object(root_obj), 0, Some("@_"), "#text", true, &mut out)?;
            }
        }
        Value::Object(map) => {
            let ordered = js_ordered_entries(map);
            let decls: Vec<(&String, &Value)> = ordered
                .iter()
                .copied()
                .filter(|(k, _)| k.starts_with('?'))
                .collect();
            for (k, v) in decls {
                write_xml_value(k, v, 0, Some("@_"), "#text", true, &mut out)?;
            }
            let content: Vec<(&String, &Value)> = ordered
                .iter()
                .copied()
                .filter(|(k, _)| !k.starts_with('?'))
                .collect();
            let is_single_root = content.len() == 1
                && !content[0].1.is_array()
                && content[0].0 != "#text"
                && !content[0].0.starts_with("@_");
            if is_single_root {
                write_xml_value(
                    content[0].0,
                    content[0].1,
                    0,
                    Some("@_"),
                    "#text",
                    true,
                    &mut out,
                )?;
            } else {
                let mut root_obj = Map::new();
                for (k, v) in content {
                    root_obj.insert(k.clone(), v.clone());
                }
                write_xml_value("root", &Value::Object(root_obj), 0, Some("@_"), "#text", true, &mut out)?;
            }
        }
        scalar => {
            out.push_str("<root>\n");
            write_xml_value("value", scalar, 1, Some("@_"), "#text", true, &mut out)?;
            out.push_str("</root>\n");
        }
    }
    if out.len() > XML_MAX_BYTES {
        return Err(R2aStepError::plain(format!(
            "XML serializer: serialized size {} exceeds limit {XML_MAX_BYTES}",
            out.len()
        )));
    }
    Ok(out.into_bytes())
}

fn serialize_xlsx(data: &Value) -> Result<Vec<u8>, R2aStepError> {
    let (items, table) = build_safe_table(data);
    if items.len() > XLSX_MAX_ROWS {
        return Err(R2aStepError::plain(format!(
            "XLSX serializer: row count {} exceeds limit {XLSX_MAX_ROWS}",
            items.len()
        )));
    }
    let cols = table
        .header
        .as_ref()
        .map(|h| h.len())
        .unwrap_or_else(|| table.rows.iter().map(|r| r.len()).max().unwrap_or(1));
    if cols > XLSX_MAX_COLS {
        return Err(R2aStepError::plain(format!(
            "XLSX serializer: column count {cols} exceeds limit {XLSX_MAX_COLS}"
        )));
    }
    if items.len().saturating_mul(cols) > MAX_CELLS {
        return Err(R2aStepError::plain(format!(
            "XLSX serializer: {} rows of {cols} columns exceed the limit of {MAX_CELLS} cells",
            items.len()
        )));
    }
    let mut wb = Workbook::new();
    let sheet = wb.add_worksheet();
    sheet
        .set_name("Sheet1")
        .map_err(|e| R2aStepError::plain(format!("XLSX sheet error: {e}")))?;

    let mut row_idx = 0u32;
    if let Some(ref h) = table.header {
        for (col_idx, name) in h.iter().enumerate() {
            sheet
                .write_string(row_idx, col_idx as u16, name)
                .map_err(|e| R2aStepError::plain(format!("XLSX write error: {e}")))?;
        }
        row_idx += 1;
    }
    for row in &table.rows {
        for (col_idx, cell) in row.iter().enumerate() {
            let c = col_idx as u16;
            let res = match cell {
                Value::Null => Ok(()).map(|_| ()),
                Value::Bool(b) => sheet.write_boolean(row_idx, c, *b).map(|_| ()),
                Value::Number(n) => {
                    if let Some(f) = n.as_f64() {
                        sheet.write_number(row_idx, c, f).map(|_| ())
                    } else {
                        sheet.write_string(row_idx, c, n.to_string()).map(|_| ())
                    }
                }
                Value::String(s) => sheet.write_string(row_idx, c, s).map(|_| ()),
                other => sheet
                    .write_string(row_idx, c, serde_json::to_string(other).unwrap_or_default())
                    .map(|_| ()),
            };
            res.map_err(|e| R2aStepError::plain(format!("XLSX write error: {e}")))?;
        }
        row_idx += 1;
    }
    let buf = wb
        .save_to_buffer()
        .map_err(|e| R2aStepError::plain(format!("XLSX save error: {e}")))?;
    if buf.len() > XLSX_MAX_BYTES {
        return Err(R2aStepError::plain(format!(
            "XLSX serializer: serialized size exceeds limit {XLSX_MAX_BYTES}"
        )));
    }
    Ok(buf)
}

// ── 2. kineticflux.record_artifact (v2) ──────────────────────────────────────

pub async fn run_record_artifact(
    inputs: &Value,
    ctx: &R2aStepContext<'_>,
) -> Result<Value, R2aStepError> {
    let file_val = inputs
        .get("file")
        .ok_or_else(|| R2aStepError::plain("file is required"))?;
    let file = decode_file_handle(file_val).map_err(R2aStepError::plain)?;

    let dest = inputs
        .get("destination")
        .and_then(Value::as_object)
        .ok_or_else(|| R2aStepError::plain("destination must be an object"))?;
    if dest.get("kind").and_then(Value::as_str) != Some("S3") {
        return Err(R2aStepError::plain("destination.kind must be 'S3'"));
    }
    let conn_id = dest
        .get("connectorInstanceId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| R2aStepError::plain("connectorInstanceId is required"))?;
    let bucket_key = dest
        .get("bucketKey")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| R2aStepError::plain("bucketKey is required"))?;
    let expiry_seconds = opt_int_in_range(
        &Value::Object(dest.clone()),
        "expirySeconds",
        MIN_ARTIFACT_EXPIRY_SECONDS,
        MAX_ARTIFACT_EXPIRY_SECONDS,
    )?;
    let user_metadata_obj = opt_obj(inputs, "metadata")?;

    let actual_bytes = file.bytes.len();
    if file.declared_size > FILE_HANDLE_MAX_BYTES || actual_bytes > FILE_HANDLE_MAX_BYTES {
        let reported = file.declared_size.max(actual_bytes);
        return Err(R2aStepError::plain(format!(
            "Record Artifact: file handle is {reported} bytes, which exceeds the {FILE_HANDLE_MAX_BYTES}-byte inline limit."
        )));
    }

    let Some(store) = ctx.artifact_store else {
        return Err(R2aStepError::plain(
            "RecordArtifact: artifactStore not available — ensure the worker is configured for artifact storage.",
        ));
    };
    if store.is_noop() {
        return Err(R2aStepError::plain(
            "RecordArtifact: artifactStore not available — ensure the worker is configured for artifact storage.",
        ));
    }

    let mut clean_dest = Map::new();
    clean_dest.insert("kind".into(), Value::String("S3".into()));
    clean_dest.insert("connectorInstanceId".into(), Value::String(conn_id.into()));
    clean_dest.insert("bucketKey".into(), Value::String(bucket_key.into()));
    if let Some(exp) = expiry_seconds {
        clean_dest.insert("expirySeconds".into(), Value::from(exp));
    }
    let clean_dest_val = Value::Object(clean_dest);

    let meta = ArtifactWriteMeta {
        mime_type: file.mime_type.clone(),
        filename: file.filename.clone(),
        flow_run_id: ctx.flow_run_id.to_string(),
        vertex_id: ctx.vertex_id.to_string(),
    };
    if let Some(wg) = ctx.write_guard {
        wg.before_write(ctx.vertex_id, false)
            .await
            .map_err(|e| match e {
                crate::runtime_services::WriteGuardError::TakenOver => R2aStepError::taken_over(),
                crate::runtime_services::WriteGuardError::Cancelled => {
                    R2aStepError::cancelled("RecordArtifact cancelled: run aborted")
                }
                crate::runtime_services::WriteGuardError::Other(m) => R2aStepError::plain(m),
            })?;
    }
    let written = store
        .write(&clean_dest_val, &file.bytes, &meta, ctx.cancel_rx.clone())
        .await
        .map_err(|e| {
            if e.to_ascii_lowercase().contains("cancel") {
                R2aStepError::cancelled(e)
            } else {
                R2aStepError::plain(e)
            }
        })?;

    let placeholder_id = Uuid::new_v4().to_string();
    let user_metadata = user_metadata_obj.map(|m| Value::Object(m.clone()));
    if let Some(acc) = ctx.recorded_artifacts {
        acc.lock()
            .expect("recorded artifacts lock")
            .push(RecordedArtifact {
                placeholder_id: placeholder_id.clone(),
                vertex_id: ctx.vertex_id.to_string(),
                destination_kind: "S3".to_string(),
                destination_ref: written.destination_ref,
                destination: clean_dest_val,
                filename: file.filename.clone(),
                mime_type: file.mime_type.clone(),
                size_bytes: written.size_bytes,
                checksum: written.checksum,
                metadata: user_metadata,
            });
    }

    Ok(json!({
        "runArtifactId": placeholder_id,
        "sizeBytes": written.size_bytes,
        "mimeType": file.mime_type,
        "filename": file.filename,
    }))
}

// ── 3. core.xml-parse (v4) ───────────────────────────────────────────────────

fn decode_predefined_entities(text: &str) -> String {
    static ENT_RE: OnceLock<Regex> = OnceLock::new();
    let re = ENT_RE
        .get_or_init(|| Regex::new(r"(?i)&(amp|lt|gt|quot|apos|#0*\d{1,7}|#x0*[\da-f]{1,6});").unwrap());
    re.replace_all(text, |caps: &regex::Captures<'_>| {
        let ref_s = &caps[1];
        if let Some(num_s) = ref_s.strip_prefix('#') {
            let code = if let Some(hex_s) = num_s.strip_prefix('x').or_else(|| num_s.strip_prefix('X')) {
                u32::from_str_radix(hex_s, 16).ok()
            } else {
                num_s.parse::<u32>().ok()
            };
            if let Some(c) = code.filter(|&cp| {
                matches!(cp, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF)
            }).and_then(char::from_u32) {
                return c.to_string();
            }
            return caps[0].to_string();
        }
        match ref_s.to_ascii_lowercase().as_str() {
            "amp" => "&".to_string(),
            "lt" => "<".to_string(),
            "gt" => ">".to_string(),
            "quot" => "\"".to_string(),
            "apos" => "'".to_string(),
            _ => caps[0].to_string(),
        }
    })
    .into_owned()
}

fn convert_xml_value(text: &str) -> Value {
    static PLAIN_NUM: OnceLock<Regex> = OnceLock::new();
    if text == "true" {
        return Value::Bool(true);
    }
    if text == "false" {
        return Value::Bool(false);
    }
    let re = PLAIN_NUM.get_or_init(|| Regex::new(r"^-?(?:(?:0|[1-9]\d*)(?:\.\d+)?|\.\d+)$").unwrap());
    if re.is_match(text) {
        let digit_count = text.bytes().filter(|b| b.is_ascii_digit()).count();
        if digit_count <= 15 {
            if let Ok(n) = text.parse::<f64>() {
                if n.is_finite() {
                    let norm = if n == 0.0 { 0.0 } else { n };
                    if norm.fract() == 0.0 && norm >= (i64::MIN as f64) && norm <= (i64::MAX as f64) {
                        return Value::from(norm as i64);
                    }
                    if let Some(jn) = serde_json::Number::from_f64(norm) {
                        return Value::Number(jn);
                    }
                }
            }
        }
    }
    Value::String(text.to_string())
}

fn is_xml_name_start_char(c: char) -> bool {
    let cp = c as u32;
    c == ':'
        || c.is_ascii_alphabetic()
        || c == '_'
        || matches!(
            cp,
            0x00C0..=0x00D6
                | 0x00D8..=0x00F6
                | 0x00F8..=0x02FF
                | 0x0370..=0x037D
                | 0x037F..=0x1FFF
                | 0x200C..=0x200D
                | 0x2070..=0x218F
                | 0x2C00..=0x2FEF
                | 0x3001..=0xD7FF
                | 0xF900..=0xFDCF
                | 0xFDF0..=0xFFFD
        )
}

fn is_xml_name_char(c: char) -> bool {
    let cp = c as u32;
    is_xml_name_start_char(c)
        || c == '-'
        || c == '.'
        || c.is_ascii_digit()
        || matches!(cp, 0x00B7 | 0x0300..=0x036F | 0x203F..=0x2040)
}

fn is_valid_xml_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    is_xml_name_start_char(first) && chars.all(is_xml_name_char)
}

fn sanitize_parsed_xml_tag_name(tag: &str) -> Result<String, R2aStepError> {
    if matches!(tag, "__proto__" | "constructor" | "prototype") {
        return Err(R2aStepError::plain(format!(
            "XML parse failed: [SECURITY] Invalid name: \"{tag}\" is a reserved JavaScript keyword that could cause prototype pollution"
        )));
    }
    if matches!(
        tag,
        "hasOwnProperty"
            | "toString"
            | "valueOf"
            | "__defineGetter__"
            | "__defineSetter__"
            | "__lookupGetter__"
            | "__lookupSetter__"
    ) {
        return Ok(format!("__{tag}"));
    }
    Ok(tag.to_string())
}

fn byte_index_at_utf16_offset(s: &str, target_utf16: usize) -> usize {
    let mut acc = 0usize;
    for (byte_idx, ch) in s.char_indices() {
        if acc >= target_utf16 {
            return byte_idx;
        }
        acc += ch.len_utf16();
    }
    s.len()
}

/// Normalize XML for `quick-xml` to match `fast-xml-parser` (`allowBooleanAttributes: true`,
/// invalid attribute names rejected, non-CDATA `<![...]]>` parsed with `fxp` offset semantics).
fn normalize_xml_for_quick_xml(xml: &str) -> Result<String, R2aStepError> {
    let bytes = xml.as_bytes();
    let mut out = String::with_capacity(xml.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let ch = xml[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Handle `<![` that is NOT `<![CDATA[` using fast-xml-parser's `substring(l + 9, n)`.
        if xml[i..].starts_with("<![") && !xml[i..].starts_with("<![CDATA[") {
            let Some(rel_end) = xml[i..].find("]]>") else {
                return Err(R2aStepError::plain("XML parse failed: CDATA is not closed."));
            };
            let rest = &xml[i..];
            let close_utf16 = rest[..rel_end].encode_utf16().count();
            let start_utf16 = 9usize;
            let (lo, hi) = if start_utf16 <= close_utf16 {
                (start_utf16, close_utf16)
            } else {
                (close_utf16, start_utf16)
            };
            let lo_b = byte_index_at_utf16_offset(rest, lo);
            let hi_b = byte_index_at_utf16_offset(rest, hi);
            out.push_str("<![CDATA[");
            out.push_str(&rest[lo_b..hi_b]);
            out.push_str("]]>");
            i += rel_end + 3;
            continue;
        }
        // Skip comments, CDATA, PI, declarations, closing tags verbatim.
        if xml[i..].starts_with("<!--")
            || xml[i..].starts_with("<![CDATA[")
            || xml[i..].starts_with("<?")
            || xml[i..].starts_with("<!")
            || xml[i..].starts_with("</")
        {
            let end_marker = if xml[i..].starts_with("<!--") {
                "-->"
            } else if xml[i..].starts_with("<![CDATA[") {
                "]]>"
            } else {
                ">"
            };
            if let Some(rel) = xml[i..].find(end_marker) {
                let end = i + rel + end_marker.len();
                out.push_str(&xml[i..end]);
                i = end;
                continue;
            }
            out.push_str(&xml[i..]);
            break;
        }
        // Find end of opening tag respecting quotes.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() {
            out.push_str(&xml[i..]);
            break;
        }
        let tag_inner = &xml[i + 1..j];
        let self_close = tag_inner.ends_with('/');
        let content = if self_close {
            &tag_inner[..tag_inner.len() - 1]
        } else {
            tag_inner
        };
        if content.is_empty() || content.as_bytes()[0].is_ascii_whitespace() {
            return Err(R2aStepError::plain("XML parse failed: Invalid space after '<'."));
        }
        let mut parts_out = String::new();
        let cb = content.as_bytes();
        let mut k = 0;
        // Copy tag name and validate it (rejects `<éa="TRUE"/>` with missing space before attr).
        let tag_start = k;
        while k < cb.len() && !cb[k].is_ascii_whitespace() {
            let ch = content[k..].chars().next().unwrap();
            parts_out.push(ch);
            k += ch.len_utf8();
        }
        let tag_name = &content[tag_start..k];
        if !is_valid_xml_name(tag_name) {
            return Err(R2aStepError::plain(format!(
                "XML parse failed: Tag '{tag_name}' is an invalid name."
            )));
        }
        // Process attributes: validate name (with or without `=`), keep `name=value`, drop bare `name`.
        while k < cb.len() {
            while k < cb.len() && cb[k].is_ascii_whitespace() {
                k += 1;
            }
            if k >= cb.len() {
                break;
            }
            let name_start = k;
            while k < cb.len() && !cb[k].is_ascii_whitespace() && cb[k] != b'=' {
                k += 1;
            }
            let name = &content[name_start..k];
            if !is_valid_xml_name(name) {
                return Err(R2aStepError::plain(format!(
                    "XML parse failed: Attribute '{name}' is an invalid name."
                )));
            }
            let mut m = k;
            while m < cb.len() && cb[m].is_ascii_whitespace() {
                m += 1;
            }
            if m < cb.len() && cb[m] == b'=' {
                m += 1;
                while m < cb.len() && cb[m].is_ascii_whitespace() {
                    m += 1;
                }
                if m < cb.len() && (cb[m] == b'"' || cb[m] == b'\'') {
                    let q = cb[m];
                    m += 1;
                    while m < cb.len() && cb[m] != q {
                        m += 1;
                    }
                    if m < cb.len() {
                        m += 1;
                    }
                } else {
                    while m < cb.len() && !cb[m].is_ascii_whitespace() {
                        m += 1;
                    }
                }
                parts_out.push(' ');
                parts_out.push_str(name);
                parts_out.push_str(&content[k..m]);
                k = m;
            }
            // else: valid bare boolean attribute dropped (matches fast-xml-parser output).
        }
        out.push('<');
        out.push_str(&parts_out);
        if self_close {
            out.push('/');
        }
        out.push('>');
        i = j + 1;
    }
    Ok(out)
}

struct XmlFrame {
    tag: String,
    attrs: Map<String, Value>,
    children: Vec<(String, Value)>,
    text_parts: Vec<(String, bool)>, // (text, is_cdata)
    last_was_text: bool,
}

fn insert_xml_child(
    map: &mut Map<String, Value>,
    key: String,
    val: Value,
    array_tags: &HashSet<String>,
) {
    // Use entry() so repeated tags preserve FIRST-SEEN key order (never Map::remove!).
    match map.entry(key) {
        serde_json::map::Entry::Occupied(mut occ) => {
            let slot = occ.get_mut();
            match slot {
                Value::Array(arr) => arr.push(val),
                other => {
                    let prev = std::mem::replace(other, Value::Null);
                    *other = Value::Array(vec![prev, val]);
                }
            }
        }
        serde_json::map::Entry::Vacant(vac) => {
            if array_tags.contains(vac.key()) {
                vac.insert(Value::Array(vec![val]));
            } else {
                vac.insert(val);
            }
        }
    }
}

fn format_js_scalar_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => format_js_number(n),
        Value::Null => String::new(),
        other => to_js_json_compact(other),
    }
}

fn finalize_xml_frame(
    frame: XmlFrame,
    text_node_name: &str,
    convert_values: bool,
    array_tags: &HashSet<String>,
) -> Value {
    // Match fast-xml-parser: normal text segments are trimmed (skip empty); CDATA is NOT trimmed (skip empty);
    // tagValueProcessor runs on EACH segment individually (including CDATA); a single segment keeps its typed
    // value, while 2+ segments are concatenated as JS strings (e.g. `1.50<_y/>1` -> `"1.5" + "1"` = `"1.51"`).
    let mut converted_parts: Vec<Value> = Vec::new();
    for (part, is_cdata) in frame.text_parts {
        let piece = if is_cdata { part.as_str() } else { part.trim() };
        if !is_cdata && piece.is_empty() {
            continue;
        }
        // Empty CDATA still counts as a text segment in fast-xml-parser, turning adjacent
        // single converted values (e.g. `true<![CDATA[]]>`) into strings (`"true"`).
        if is_cdata && piece.is_empty() {
            converted_parts.push(Value::String(String::new()));
            continue;
        }
        let val = if convert_values {
            convert_xml_value(piece)
        } else {
            Value::String(piece.to_string())
        };
        converted_parts.push(val);
    }

    let text_val = match converted_parts.len() {
        0 => None,
        1 => Some(converted_parts.pop().unwrap()),
        _ => {
            let mut joined = String::new();
            for p in &converted_parts {
                joined.push_str(&format_js_scalar_str(p));
            }
            Some(Value::String(joined))
        }
    };

    let has_attrs = !frame.attrs.is_empty();
    let has_children = !frame.children.is_empty();

    if !has_attrs && !has_children {
        return text_val.unwrap_or_else(|| Value::String(String::new()));
    }

    // Match fast-xml-parser key order: children first, then #text, then @_ attributes.
    let mut obj = Map::new();
    for (ck, cv) in frame.children {
        insert_xml_child(&mut obj, ck, cv, array_tags);
    }
    if let Some(tv) = text_val {
        if !matches!(&tv, Value::String(s) if s.is_empty()) {
            obj.insert(text_node_name.to_string(), tv);
        }
    }
    for (ak, av) in frame.attrs {
        obj.insert(ak, av);
    }
    Value::Object(obj)
}

fn parse_pi_attrs(raw_attrs: &str, attribute_prefix: &str) -> Result<Map<String, Value>, R2aStepError> {
    let mut attrs = Map::new();
    let bytes = raw_attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = &raw_attrs[name_start..i];
        if !is_valid_xml_name(name) {
            return Err(R2aStepError::plain(format!(
                "XML parse failed: Attribute '{name}' is an invalid name."
            )));
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(R2aStepError::plain(format!(
                "XML parse failed: Attribute '{name}' is missing '='."
            )));
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            return Err(R2aStepError::plain(format!(
                "XML parse failed: Attribute '{name}' value must be quoted."
            )));
        }
        let q = bytes[i];
        i += 1;
        let vs = i;
        while i < bytes.len() && bytes[i] != q {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(R2aStepError::plain(format!(
                "XML parse failed: Attribute '{name}' has an unclosed quote."
            )));
        }
        let val = &raw_attrs[vs..i];
        i += 1;
        let decoded = decode_predefined_entities(val).trim().to_string();
        attrs.insert(format!("{attribute_prefix}{name}"), Value::String(decoded));
    }
    Ok(attrs)
}

fn extract_attrs(
    e: &BytesStart<'_>,
    preserve_attributes: bool,
    attribute_prefix: &str,
) -> Result<Map<String, Value>, String> {
    let mut attrs = Map::new();
    if !preserve_attributes {
        return Ok(attrs);
    }
    for attr in e.attributes() {
        let attr = attr.map_err(|err| format!("XML parse failed: {err}"))?;
        let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
        let raw_val = String::from_utf8_lossy(&attr.value).into_owned();
        // Match fast-xml-parser default `trimValues: true`: decode then trim whitespace.
        let decoded = decode_predefined_entities(&raw_val).trim().to_string();
        // Attributes ALWAYS stay strings in fast-xml-parser even when convertValues is true.
        attrs.insert(format!("{attribute_prefix}{key}"), Value::String(decoded));
    }
    Ok(attrs)
}

pub fn run_xml_parse(inputs: &Value) -> Result<Value, R2aStepError> {
    let op = opt_str(inputs, "operation")?.unwrap_or("parse");
    if op != "parse" && op != "build" {
        return Err(R2aStepError::plain(format!(
            "Invalid operation '{op}': expected parse or build"
        )));
    }
    let data = inputs.get("data").cloned().unwrap_or(Value::Null);
    let preserve_attributes = opt_bool(inputs, "preserveAttributes")?.unwrap_or(true);
    let attribute_prefix = opt_str(inputs, "attributePrefix")?.unwrap_or("@_");
    let text_node_name = opt_str(inputs, "textNodeName")?.unwrap_or("#text");
    let convert_values = opt_bool(inputs, "convertValues")?.unwrap_or(true);
    let array_tags: HashSet<String> = opt_str_array(inputs, "arrayTags")?
        .unwrap_or_default()
        .into_iter()
        .collect();
    let root_name = opt_str(inputs, "rootName")?;

    if op == "parse" {
        let Some(xml_str) = data.as_str() else {
            return Err(R2aStepError::plain("parse requires data to be a string"));
        };
        if xml_str.len() > XML_PARSE_MAX_INPUT_BYTES {
            return Err(R2aStepError::plain("XML input exceeds 25 MB cap"));
        }
        let trimmed = xml_str.trim();
        if trimmed.is_empty() || !trimmed.starts_with('<') {
            return Err(R2aStepError::plain("XML parse failed: invalid XML document"));
        }

        let normalized_xml = normalize_xml_for_quick_xml(trimmed)?;
        let mut reader = XmlReader::from_str(&normalized_xml);
        reader.config_mut().trim_text(false);
        reader.config_mut().check_end_names = true;

        let mut stack: Vec<XmlFrame> = Vec::new();
        let mut root_map = Map::new();
        let mut saw_element = false;
        let mut buf = Vec::new();

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(ref e)) => {
                    if stack.len() >= MAX_XML_PARSE_DEPTH {
                        return Err(R2aStepError::plain(format!(
                            "XML parse failed: maximum nesting depth ({MAX_XML_PARSE_DEPTH}) exceeded"
                        )));
                    }
                    saw_element = true;
                    let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                    let _ = sanitize_parsed_xml_tag_name(&tag)?;
                    let attrs = extract_attrs(e, preserve_attributes, attribute_prefix)
                        .map_err(R2aStepError::plain)?;
                    if let Some(parent) = stack.last_mut() {
                        parent.last_was_text = false;
                    }
                    stack.push(XmlFrame {
                        tag,
                        attrs,
                        children: Vec::new(),
                        text_parts: Vec::new(),
                        last_was_text: false,
                    });
                }
                Ok(Event::Empty(ref e)) => {
                    if stack.len() >= MAX_XML_PARSE_DEPTH {
                        return Err(R2aStepError::plain(format!(
                            "XML parse failed: maximum nesting depth ({MAX_XML_PARSE_DEPTH}) exceeded"
                        )));
                    }
                    saw_element = true;
                    let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                    let safe_tag = sanitize_parsed_xml_tag_name(&tag)?;
                    let attrs = extract_attrs(e, preserve_attributes, attribute_prefix)
                        .map_err(R2aStepError::plain)?;
                    let val = finalize_xml_frame(
                        XmlFrame {
                            tag: tag.clone(),
                            attrs,
                            children: Vec::new(),
                            text_parts: Vec::new(),
                            last_was_text: false,
                        },
                        text_node_name,
                        convert_values,
                        &array_tags,
                    );
                    if let Some(parent) = stack.last_mut() {
                        parent.last_was_text = false;
                        parent.children.push((safe_tag, val));
                    } else {
                        insert_xml_child(&mut root_map, safe_tag, val, &array_tags);
                    }
                }
                Ok(Event::End(ref e)) => {
                    let end_tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                    let Some(frame) = stack.pop() else {
                        return Err(R2aStepError::plain(format!(
                            "XML parse failed: unexpected closing tag </{end_tag}>"
                        )));
                    };
                    if frame.tag != end_tag {
                        return Err(R2aStepError::plain(format!(
                            "XML parse failed: mismatched closing tag </{end_tag}> for <{}>",
                            frame.tag
                        )));
                    }
                    let safe_tag = sanitize_parsed_xml_tag_name(&frame.tag)?;
                    let val = finalize_xml_frame(frame, text_node_name, convert_values, &array_tags);
                    if let Some(parent) = stack.last_mut() {
                        parent.last_was_text = false;
                        parent.children.push((safe_tag, val));
                    } else {
                        insert_xml_child(&mut root_map, safe_tag, val, &array_tags);
                    }
                }
                Ok(Event::Text(ref e)) => {
                    let raw = String::from_utf8_lossy(e.as_ref()).into_owned();
                    let decoded = decode_predefined_entities(&raw);
                    if let Some(top) = stack.last_mut() {
                        if top.last_was_text {
                            if let Some((last, false)) = top.text_parts.last_mut() {
                                last.push_str(&decoded);
                            } else {
                                top.text_parts.push((decoded, false));
                            }
                        } else {
                            top.text_parts.push((decoded, false));
                            top.last_was_text = true;
                        }
                    } else if !decoded.trim().is_empty() {
                        return Err(R2aStepError::plain("XML parse failed: unexpected text outside root element"));
                    }
                }
                Ok(Event::CData(ref e)) => {
                    let raw = String::from_utf8_lossy(e.as_ref()).into_owned();
                    if let Some(top) = stack.last_mut() {
                        top.last_was_text = false;
                        top.text_parts.push((raw, true));
                    }
                }
                Ok(Event::Decl(ref d)) => {
                    if stack.is_empty() {
                        let dm = if preserve_attributes {
                            let raw = String::from_utf8_lossy(d.as_ref());
                            let after_target = raw.strip_prefix("xml").unwrap_or(&raw);
                            parse_pi_attrs(after_target, attribute_prefix)?
                        } else {
                            Map::new()
                        };
                        root_map.insert(
                            "?xml".to_string(),
                            if dm.is_empty() {
                                Value::String(String::new())
                            } else {
                                Value::Object(dm)
                            },
                        );
                    }
                }
                Ok(Event::PI(ref pi)) => {
                    if stack.is_empty() {
                        let target = String::from_utf8_lossy(pi.target()).into_owned();
                        let dm = if preserve_attributes {
                            let raw = String::from_utf8_lossy(pi.content());
                            parse_pi_attrs(&raw, attribute_prefix)?
                        } else {
                            Map::new()
                        };
                        root_map.insert(
                            format!("?{target}"),
                            if dm.is_empty() {
                                Value::String(String::new())
                            } else {
                                Value::Object(dm)
                            },
                        );
                    }
                }
                // SECURITY (runner-46-F1): ignore DTD declarations completely — never expand custom entities.
                Ok(Event::DocType(_)) | Ok(Event::Comment(_)) => {}
                Ok(Event::Eof) => break,
                Err(e) => {
                    return Err(R2aStepError::plain(format!("XML parse failed: {e}")));
                }
            }
            buf.clear();
        }
        if !saw_element {
            return Err(R2aStepError::plain("XML parse failed: no root element found"));
        }
        if let Some(unclosed) = stack.last() {
            return Err(R2aStepError::plain(format!(
                "XML parse failed: unclosed tag <{}>",
                unclosed.tag
            )));
        }

        let result = Value::Object(root_map);
        let serialized_len = serde_json::to_string(&result).map(|s| s.len()).unwrap_or(0);
        if serialized_len > XML_PARSE_MAX_OUTPUT_BYTES {
            return Err(R2aStepError::plain("XML parse output exceeds 10 MB cap"));
        }
        return Ok(json!({ "result": result }));
    }

    // build
    if !data.is_object() && !data.is_array() {
        return Err(R2aStepError::plain("build requires data to be an object"));
    }
    let payload = if let (Some(rn), Value::Object(_)) = (root_name, &data) {
        let mut m = Map::new();
        m.insert(rn.to_string(), data);
        Value::Object(m)
    } else {
        data
    };
    let ap = if preserve_attributes {
        Some(attribute_prefix)
    } else {
        None
    };
    let mut out = String::new();
    match payload {
        Value::Object(map) => {
            for (k, v) in js_ordered_entries(&map) {
                write_xml_value(k, v, 0, ap, text_node_name, false, &mut out)?;
            }
        }
        Value::Array(arr) => {
            // fast-xml-parser XMLBuilder indexes top-level arrays as <_0>, <_1>, ...
            for (i, item) in arr.iter().enumerate() {
                write_xml_value(&format!("_{i}"), item, 0, ap, text_node_name, false, &mut out)?;
            }
        }
        _ => {}
    }
    Ok(json!({ "result": out }))
}

// ── 4. core.file-download (v5) ───────────────────────────────────────────────

pub async fn run_file_download(
    inputs: &Value,
    ctx: &R2aStepContext<'_>,
) -> Result<Value, R2aStepError> {
    let conn_id = req_str(inputs, "httpConnection")?;
    let raw_url = req_str(inputs, "url")?;
    validate_url_syntax(raw_url, "url")?;
    let max_size_mb = require_int_in_range(inputs, "maxSizeMb", 50, 1, 50)? as usize;
    let timeout_ms = require_int_in_range(inputs, "timeoutMs", 30_000, 1, u64::MAX)?;
    let max_bytes = max_size_mb * 1024 * 1024;
    let extra_headers = opt_str_map(inputs, "extraHeaders")?;
    let (headers, cred_headers) =
        resolve_poke_http_headers(ctx, "file-download", conn_id, extra_headers).await?;

    if ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(R2aStepError::cancelled("File download cancelled: run aborted"));
    }

    let opts = HttpGuardOptions {
        allow_insecure_http: ctx.allow_insecure_http,
        allow_private_ips: ctx.allow_private_ips,
        max_response_bytes: max_bytes,
        max_redirects: 5,
        timeout: Duration::from_millis(timeout_ms),
        credential_headers: cred_headers,
        extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
        cancel_rx: ctx.cancel_rx.clone(),
        org_id: Some(ctx.organization_id.to_string()),
        test_origin_rewrites: ctx
            .test_endpoint_overrides
            .map(|o| o.http_origin_rewrites.clone())
            .unwrap_or_default(),
        ..HttpGuardOptions::default()
    };

    let resp = guarded_fetch_in_scope(
        raw_url,
        "GET",
        headers,
        None,
        &opts,
        ctx.witness,
        ctx.effect_scope,
        crate::repeat_safety::RequestKind::Read,
        false,
    )
    .await
    .map_err(|err| match &err {
        HttpGuardError::Cancelled => R2aStepError::cancelled("File download cancelled: run aborted"),
        HttpGuardError::Timeout(_) => R2aStepError::http_guard(
            &err,
            format!("File download timed out after {timeout_ms}ms"),
            true,
        )
        .with_code("CONNECTOR_NETWORK_ERROR"),
        HttpGuardError::ResponseTooLarge(_) => {
            R2aStepError::http_guard(&err, format!("File exceeds {max_size_mb} MB cap"), false)
        }
        HttpGuardError::TooManyRedirects(_) => {
            R2aStepError::http_guard(&err, "File download failed: too many redirects (>5)", false)
        }
        HttpGuardError::PreResponseTransport(m) | HttpGuardError::PostSendTransport(m) => {
            R2aStepError::http_guard(&err, format!("File download failed: {m}"), true)
                .with_code("CONNECTOR_NETWORK_ERROR")
        }
        HttpGuardError::Transport(_) | HttpGuardError::BodyStalled(_) => {
            R2aStepError::http_guard(&err, format!("File download failed: {err}"), true)
                .with_code("CONNECTOR_NETWORK_ERROR")
        }
        other => R2aStepError::http_guard(&err, format!("File download failed: {other}"), false),
    })?;

    if (300..400).contains(&resp.status) && !resp.headers.contains_key("location") {
        return Err(R2aStepError::http_status(
            resp.status,
            "File download failed: redirect response with no Location header",
            None,
            false,
        )
        .with_code("CONNECTOR_API_ERROR"));
    }

    if !(200..300).contains(&resp.status) {
        let retry_after = extract_retry_after_ms(&resp.headers);
        let msg = format!("File download failed: {}", resp.status);
        let retryable = matches!(resp.status, 408 | 429) || resp.status >= 500;
        let code = if resp.status == 429 {
            "CONNECTOR_RATE_LIMITED"
        } else if matches!(resp.status, 401 | 403) {
            "CONNECTOR_AUTH_FAILED"
        } else if resp.status == 408 || resp.status >= 500 {
            "CONNECTOR_NETWORK_ERROR"
        } else {
            "CONNECTOR_API_ERROR"
        };
        return Err(
            R2aStepError::http_status(resp.status, msg, retry_after, retryable).with_code(code),
        );
    }

    let raw_ct = resp
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    let mime_type = raw_ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let mime_type = if mime_type.is_empty() {
        "application/octet-stream".to_string()
    } else {
        mime_type
    };
    let filename = resp
        .headers
        .get("content-disposition")
        .and_then(|cd| extract_filename_from_content_disposition(cd))
        .or_else(|| extract_filename_from_url(&resp.final_url))
        .unwrap_or_else(|| "download.bin".to_string());

    let byte_len = resp.body.len();
    Ok(json!({
        "file": encode_file_handle(&resp.body, &filename, &mime_type),
        "mimeType": mime_type,
        "filename": filename,
        "byteLength": byte_len,
    }))
}

// ── 5. core.file-upload (v7) ─────────────────────────────────────────────────

pub async fn run_file_upload(
    inputs: &Value,
    ctx: &R2aStepContext<'_>,
) -> Result<Value, R2aStepError> {
    let conn_id = req_str(inputs, "httpConnection")?;
    let raw_url = req_str(inputs, "url")?;
    validate_url_syntax(raw_url, "url")?;
    let file_val = inputs
        .get("file")
        .ok_or_else(|| R2aStepError::plain("file is required"))?;
    let file = decode_file_handle(file_val).map_err(R2aStepError::plain)?;

    let method = opt_str(inputs, "method")?.unwrap_or("POST");
    if method != "POST" && method != "PUT" {
        return Err(R2aStepError::plain("method must be POST or PUT"));
    }
    let mode = opt_str(inputs, "mode")?.unwrap_or("raw");
    if mode != "raw" && mode != "multipart" {
        return Err(R2aStepError::plain("mode must be raw or multipart"));
    }
    let raw_field_name = opt_str(inputs, "fieldName")?.unwrap_or("file");
    let field_name = if raw_field_name.trim().is_empty() {
        "file"
    } else {
        raw_field_name.trim()
    };
    let raw_filename = opt_str(inputs, "filename")?;
    let filename = raw_filename
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if file.filename.is_empty() {
                "upload.bin"
            } else {
                &file.filename
            }
        });
    let raw_mime = opt_str(inputs, "mimeType")?;
    let mime_type = raw_mime
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if file.mime_type.is_empty() {
                "application/octet-stream"
            } else {
                &file.mime_type
            }
        });
    let max_size_mb = require_int_in_range(inputs, "maxSizeMb", 50, 1, 50)? as usize;
    let timeout_ms = require_int_in_range(inputs, "timeoutMs", 60_000, 1, u64::MAX)?;
    let max_bytes = max_size_mb * 1024 * 1024;
    if file.bytes.len() > max_bytes {
        return Err(R2aStepError::plain(format!(
            "Upload exceeds {max_size_mb} MB cap ({} bytes)",
            file.bytes.len()
        )));
    }

    if ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(R2aStepError::cancelled("File upload cancelled: run aborted"));
    }

    let extra_headers = opt_str_map(inputs, "extraHeaders")?;
    let (mut headers, cred_headers) =
        resolve_poke_http_headers(ctx, "file-upload", conn_id, extra_headers).await?;
    // Drop any user-supplied content-type (F8: deterministic header winning).
    headers.retain(|k, _| !k.eq_ignore_ascii_case("content-type"));

    let (body_bytes, content_type) = if mode == "multipart" {
        let boundary = crate::connectors::helpers::new_boundary();
        let safe_field = field_name.replace(['"', '\r', '\n'], "");
        let safe_fname = filename.replace(['"', '\r', '\n'], "");
        let mut out = Vec::with_capacity(file.bytes.len() + 256);
        out.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{safe_field}\"; filename=\"{safe_fname}\"\r\nContent-Type: {mime_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        out.extend_from_slice(&file.bytes);
        out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        (
            Bytes::from(out),
            format!("multipart/form-data; boundary={boundary}"),
        )
    } else {
        (Bytes::from(file.bytes.clone()), mime_type.to_string())
    };
    headers.insert("content-type".to_string(), content_type);

    let opts = HttpGuardOptions {
        allow_insecure_http: ctx.allow_insecure_http,
        allow_private_ips: ctx.allow_private_ips,
        // Truncate response body at 64 KB without failing the completed upload (Verdict R2(a) #2).
        max_response_bytes: UPLOAD_RESPONSE_BODY_CAP_BYTES,
        truncate_response_at: Some(UPLOAD_RESPONSE_BODY_CAP_BYTES),
        max_redirects: 5,
        timeout: Duration::from_millis(timeout_ms),
        credential_headers: cred_headers,
        extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
        cancel_rx: ctx.cancel_rx.clone(),
        org_id: Some(ctx.organization_id.to_string()),
        // v7: PUT preserves method + body on 301/302 (POST downgrades to GET).
        preserve_put_on_301_302: true,
        write_guard: ctx.write_guard.map(|g| HttpWriteGuard {
            guard: Arc::clone(g),
            vertex_id: ctx.vertex_id.to_string(),
            harmless: false,
        }),
        test_origin_rewrites: ctx
            .test_endpoint_overrides
            .map(|o| o.http_origin_rewrites.clone())
            .unwrap_or_default(),
        ..HttpGuardOptions::default()
    };

    let resp = match guarded_fetch_in_scope(
        raw_url,
        &method,
        headers,
        Some(body_bytes),
        &opts,
        ctx.witness,
        ctx.effect_scope,
        crate::repeat_safety::RequestKind::Write,
        true,
    )
    .await
    {
        Ok(r) => r,
        Err(HttpGuardError::TakenOver) => {
            return Err(R2aStepError::taken_over());
        }
        Err(ref err @ HttpGuardError::ResponseTooLarge(_)) => {
            return Err(R2aStepError::http_guard(
                err,
                format!(
                    "File upload response exceeded {} bytes cap",
                    UPLOAD_RESPONSE_BODY_CAP_BYTES * 4
                ),
                false,
            ));
        }
        Err(HttpGuardError::Cancelled) => {
            return Err(R2aStepError::cancelled("File upload cancelled: run aborted"));
        }
        Err(ref err @ HttpGuardError::Timeout(_)) => {
            return Err(R2aStepError::http_guard(
                err,
                format!("File upload timed out after {timeout_ms}ms"),
                false,
            ));
        }
        Err(ref err @ HttpGuardError::TooManyRedirects(_)) => {
            return Err(R2aStepError::http_guard(
                err,
                "File upload failed: too many redirects (>5)",
                false,
            ));
        }
        Err(ref other) => {
            let pre_resp = matches!(other, HttpGuardError::PreResponseTransport(_));
            return Err(R2aStepError::http_guard(
                other,
                format!("File upload failed: {other}"),
                pre_resp,
            ));
        }
    };

    if (300..400).contains(&resp.status) && !resp.headers.contains_key("location") {
        return Err(R2aStepError::http_status(
            resp.status,
            "File upload failed: redirect response with no Location header",
            None,
            false,
        ));
    }

    let mut resp_body = if resp.truncated || resp.body.len() > UPLOAD_RESPONSE_BODY_CAP_BYTES {
        let slice_len = resp.body.len().min(UPLOAD_RESPONSE_BODY_CAP_BYTES);
        let truncated = String::from_utf8_lossy(&resp.body[..slice_len]);
        format!("{truncated} … [response body truncated at {UPLOAD_RESPONSE_BODY_CAP_BYTES} bytes]")
    } else {
        String::from_utf8_lossy(&resp.body).into_owned()
    };

    if !(200..300).contains(&resp.status) {
        let snippet: String = resp_body.chars().take(200).collect();
        let retry_after = extract_retry_after_ms(&resp.headers);
        let retryable = resp.status == 429;
        return Err(R2aStepError::http_status(
            resp.status,
            format!("File upload failed: {} {snippet}", resp.status),
            retry_after,
            retryable,
        ));
    }

    // F2: report 0 bytes delivered if a POST 301/302/303 downgraded to GET (body dropped).
    let body_delivered = !(resp.redirects_followed > 0 && method == "POST" && resp.effect == crate::http_guard::HttpEffect::Read);
    let _ = &mut resp_body;

    Ok(json!({
        "status": resp.status,
        "body": resp_body,
        "responseHeaders": resp.headers,
        "byteLength": if body_delivered { file.bytes.len() } else { 0 },
    }))
}

// ── 6. core.api-poller (v7) ──────────────────────────────────────────────────

fn json_deep_equal_unordered(a: &Value, b: &Value) -> bool {
    json_deep_equal_inner(a, b, 0)
}

fn json_deep_equal_inner(a: &Value, b: &Value, depth: usize) -> bool {
    if depth > MAX_COMPARE_DEPTH {
        return false;
    }
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(fx), Some(fy)) => fx == fy,
            _ => x == y,
        },
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(ax), Value::Array(ay)) => {
            ax.len() == ay.len()
                && ax
                    .iter()
                    .zip(ay.iter())
                    .all(|(x, y)| json_deep_equal_inner(x, y, depth + 1))
        }
        (Value::Object(ox), Value::Object(oy)) => {
            ox.len() == oy.len()
                && ox
                    .iter()
                    .all(|(k, vx)| oy.get(k).is_some_and(|vy| json_deep_equal_inner(vx, vy, depth + 1)))
        }
        _ => false,
    }
}

pub async fn run_api_poller(
    inputs: &Value,
    ctx: &R2aStepContext<'_>,
) -> Result<Value, R2aStepError> {
    let conn_id = req_str(inputs, "httpConnection")?;
    let raw_url = req_str(inputs, "url")?;
    validate_url_syntax(raw_url, "url")?;
    let method = opt_str(inputs, "method")?.unwrap_or("GET");
    if method != "GET" && method != "POST" {
        return Err(R2aStepError::plain("method must be GET or POST"));
    }
    let body = opt_str(inputs, "body")?;
    if body.is_some() && method != "POST" {
        return Err(R2aStepError::plain(
            "api-poller: body is only supported with method POST — a GET request cannot carry a body",
        ));
    }
    let interval_ms = require_int_in_range(inputs, "intervalMs", 5_000, 100, POLLER_MAX_INTERVAL_MS)?;
    let max_attempts =
        require_int_in_range(inputs, "maxAttempts", 12, 1, POLLER_MAX_ATTEMPTS as u64)? as usize;
    let until_status = opt_int_in_range(inputs, "untilStatus", 100, 599)?.map(|n| n as u16);
    let raw_until_json_path = opt_str(inputs, "untilJsonPath")?;
    if let Some(jp) = raw_until_json_path {
        if jp.chars().count() > 2_000 {
            return Err(R2aStepError::plain(
                "untilJsonPath must be ≤ 2 000 characters",
            ));
        }
    }
    let until_json_path = raw_until_json_path.filter(|s| !s.is_empty());
    let until_json_value = inputs.get("untilJsonValue");

    let total_wait_ms = interval_ms.saturating_mul(max_attempts.saturating_sub(1) as u64);
    if total_wait_ms > POLLER_MAX_STEP_WAIT_MS {
        return Err(R2aStepError::plain(format!(
            "This many attempts with this interval take {} minutes. The poller can wait {} minutes at most: lower maxAttempts or intervalMs, or start a flow on a schedule instead",
            (total_wait_ms + 59_999) / 60_000,
            POLLER_MAX_STEP_WAIT_MS / 60_000
        )));
    }
    if until_status.is_none() && until_json_path.is_none() {
        return Err(R2aStepError::plain(
            "Provide at least one stop condition: untilStatus or untilJsonPath",
        ));
    }

    let extra_headers = opt_str_map(inputs, "extraHeaders")?;
    let (headers, cred_headers) =
        resolve_poke_http_headers(ctx, "api-poller", conn_id, extra_headers).await?;

    let started = Instant::now();
    let mut attempts = 0usize;
    let mut last_status = 0u16;
    let mut last_body = Value::Null;
    let mut matched = false;

    while attempts < max_attempts {
        if ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(R2aStepError::cancelled("api-poller aborted"));
        }
        attempts += 1;

        let opts = HttpGuardOptions {
            allow_insecure_http: ctx.allow_insecure_http,
            allow_private_ips: ctx.allow_private_ips,
            max_response_bytes: POLLER_MAX_RESPONSE_BYTES,
            max_redirects: 5,
            timeout: Duration::from_millis(POLLER_DEFAULT_REQUEST_TIMEOUT_MS),
            credential_headers: cred_headers.clone(),
            extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
            cancel_rx: ctx.cancel_rx.clone(),
            org_id: Some(ctx.organization_id.to_string()),
            stop_redirect_on_status: until_status,
            test_origin_rewrites: ctx
                .test_endpoint_overrides
                .map(|o| o.http_origin_rewrites.clone())
                .unwrap_or_default(),
            ..HttpGuardOptions::default()
        };

        let req_kind = if crate::repeat_safety::repeat_safety_of_http_method(&method)
            == crate::repeat_safety::RepeatSafety::ReadOnly
        {
            crate::repeat_safety::RequestKind::Read
        } else {
            crate::repeat_safety::RequestKind::Write
        };
        let resp = guarded_fetch_in_scope(
            raw_url,
            &method,
            headers.clone(),
            body.map(|b| Bytes::from(b.to_string())),
            &opts,
            ctx.witness,
            ctx.effect_scope,
            req_kind,
            req_kind == crate::repeat_safety::RequestKind::Write,
        )
        .await
        .map_err(|err| match &err {
            HttpGuardError::Cancelled => R2aStepError::cancelled("api-poller aborted"),
            HttpGuardError::ResponseTooLarge(_) => R2aStepError::http_guard(
                &err,
                format!("api-poller: response body exceeded {POLLER_MAX_RESPONSE_BYTES} byte cap"),
                false,
            ),
            HttpGuardError::TooManyRedirects(_) => {
                R2aStepError::http_guard(&err, "api-poller failed: too many redirects (>5)", false)
            }
            other => R2aStepError::http_guard(&err, format!("api-poller failed: {other}"), false),
        })?;

        if (300..400).contains(&resp.status)
            && Some(resp.status) != until_status
            && !resp.headers.contains_key("location")
        {
            return Err(R2aStepError::plain(
                "api-poller failed: redirect response with no Location header",
            ));
        }

        last_status = resp.status;
        let text = String::from_utf8_lossy(&resp.body).into_owned();
        last_body = if text.is_empty() {
            Value::Null
        } else {
            crate::raw_json::parse_json_value_js(&text).unwrap_or(Value::String(text))
        };

        if let Some(target_status) = until_status {
            if last_status == target_status {
                matched = true;
                break;
            }
        }
        if let Some(jp) = until_json_path {
            let hits = select_json_path(jp, &last_body).map_err(R2aStepError::plain)?.unwrap_or_default();
            if !hits.is_empty() {
                match until_json_value {
                    None => {
                        matched = true;
                        break;
                    }
                    Some(expected) => {
                        if hits.iter().any(|h| json_deep_equal_unordered(h, expected)) {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }

        if attempts >= max_attempts {
            break;
        }
        if (started.elapsed().as_millis() as u64).saturating_add(interval_ms) > POLLER_MAX_STEP_WAIT_MS {
            break;
        }

        if let Some(ref rx) = ctx.cancel_rx {
            let mut crx = rx.clone();
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                _ = async {
                    while !*crx.borrow() {
                        if crx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => return Err(R2aStepError::cancelled("api-poller aborted")),
            }
        } else {
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
        }
    }

    Ok(json!({
        "status": last_status,
        "body": last_body,
        "attempts": attempts,
        "matched": matched,
        "elapsedMs": started.elapsed().as_millis() as u64,
    }))
}

// ── 7. core.vector-search (v3) ───────────────────────────────────────────────

#[derive(Clone)]
struct StoredVectorDoc {
    id: String,
    text: String,
    embedding: Vec<f64>,
    norm: f64,
    metadata: Value,
    bytes: usize,
}

struct VectorBucket {
    docs: Vec<StoredVectorDoc>,
    bytes: usize,
    used_at: Instant,
    order_seq: u64,
}

#[derive(Default)]
struct InMemoryVectorStore {
    buckets: HashMap<String, VectorBucket>,
    seq: u64,
}

fn global_vector_store() -> &'static Mutex<InMemoryVectorStore> {
    static STORE: OnceLock<Mutex<InMemoryVectorStore>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(InMemoryVectorStore::default()))
}

pub fn reset_in_memory_vector_store() {
    global_vector_store()
        .lock()
        .expect("vector store lock")
        .buckets
        .clear();
}

fn l2_norm(v: &[f64]) -> f64 {
    v.iter().map(|x| x * x).sum::<f64>().sqrt()
}

fn cosine(a: &[f64], b: &[f64], norm_a: f64, norm_b: f64) -> f64 {
    let denom = norm_a * norm_b;
    if denom == 0.0 {
        return 0.0;
    }
    let dot: f64 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    dot / denom
}

fn jsonb_contains(container: &Value, contained: &Value) -> bool {
    jsonb_contains_inner(container, contained, 0)
}

fn jsonb_contains_inner(container: &Value, contained: &Value, depth: usize) -> bool {
    if depth > MAX_COMPARE_DEPTH {
        return false;
    }
    match contained {
        Value::Object(cm) => {
            let Some(m) = container.as_object() else {
                return false;
            };
            cm.iter()
                .all(|(k, v)| m.get(k).is_some_and(|cv| jsonb_contains_inner(cv, v, depth + 1)))
        }
        Value::Array(ca) => {
            let Some(a) = container.as_array() else {
                return false;
            };
            ca.iter()
                .all(|ce| a.iter().any(|cc| jsonb_contains_inner(cc, ce, depth + 1)))
        }
        // `1` and `1.0` are one number, as in JavaScript and in Postgres.
        Value::Number(number) => container.is_number() && container.as_f64() == number.as_f64(),
        scalar => container == scalar,
    }
}

fn vector_doc_bytes(id: &str, text: &str, emb: &[f64], metadata: &Value) -> usize {
    200 + 8 * emb.len()
        + 2 * (id.len() + text.len() + serde_json::to_string(metadata).map(|s| s.len()).unwrap_or(2))
}

fn parse_number_vec(v: &Value, field_name: &str) -> Result<Vec<f64>, R2aStepError> {
    let arr = v
        .as_array()
        .ok_or_else(|| R2aStepError::plain(format!("{field_name} must be a non-empty number array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let n = item
            .as_f64()
            .filter(|f| f.is_finite())
            .ok_or_else(|| R2aStepError::plain(format!("{field_name} must contain finite numbers")))?;
        out.push(n);
    }
    Ok(out)
}

fn is_safe_table_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_]*$").unwrap())
        .is_match(name)
}

fn to_vector_literal(v: &[f64]) -> String {
    let mut out = String::with_capacity(v.len() * 8 + 2);
    out.push('[');
    for (i, n) in v.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&n.to_string());
    }
    out.push(']');
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct VectorSearchMatch {
    pub id: String,
    pub text: String,
    pub score: f64,
    pub metadata: Option<Value>,
}

pub fn vector_search_score_json(score: f64) -> Value {
    if score.is_finite()
        && score.fract() == 0.0
        && score.abs() <= 9_007_199_254_740_991.0
    {
        Value::Number(serde_json::Number::from(if score == 0.0 {
            0i64
        } else {
            score as i64
        }))
    } else {
        json!(score)
    }
}

pub fn vector_search_query_in_memory(
    organization_id: &str,
    namespace: &str,
    query_vector: &[f64],
    top_k: usize,
    metadata_filter: Option<&Value>,
) -> Result<Vec<VectorSearchMatch>, String> {
    if query_vector.is_empty() {
        return Err("queryVector must be a non-empty number array".to_string());
    }
    let bucket_key = format!("{organization_id}::{namespace}");
    let mut store = global_vector_store().lock().expect("vector store lock");
    store
        .buckets
        .retain(|_, b| b.used_at.elapsed() <= IN_MEMORY_IDLE_TTL);
    store.seq += 1;
    let next_seq = store.seq;
    let Some(bucket) = store.buckets.get_mut(&bucket_key) else {
        return Ok(Vec::new());
    };
    bucket.used_at = Instant::now();
    bucket.order_seq = next_seq;
    if let Some(first) = bucket.docs.first() {
        if query_vector.len() != first.embedding.len() {
            return Err(format!(
                "queryVector dimension {} does not match stored embedding dimension {}",
                query_vector.len(),
                first.embedding.len()
            ));
        }
    }
    let qn = l2_norm(query_vector);
    let mut scored: Vec<(f64, &StoredVectorDoc)> = bucket
        .docs
        .iter()
        .filter(|d| metadata_filter.is_none_or(|f| jsonb_contains(&d.metadata, f)))
        .map(|d| (cosine(query_vector, &d.embedding, qn, d.norm), d))
        .collect();
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    Ok(scored
        .into_iter()
        .take(top_k)
        .map(|(score, d)| VectorSearchMatch {
            id: d.id.clone(),
            text: d.text.clone(),
            score,
            metadata: Some(d.metadata.clone()),
        })
        .collect())
}

pub fn vector_search_upsert_in_memory(
    organization_id: &str,
    namespace: &str,
    docs: &[Value],
) -> Result<Vec<String>, String> {
    if docs.is_empty() {
        return Err("documents must contain at least one entry".to_string());
    }
    if docs.len() > PGVECTOR_UPSERT_CAP {
        return Err(format!("documents: max {PGVECTOR_UPSERT_CAP} per upsert call"));
    }
    let org_prefix = format!("{organization_id}::");
    let bucket_key = format!("{organization_id}::{namespace}");
    let mut parsed_docs = Vec::with_capacity(docs.len());
    let mut first_dim: Option<usize> = None;
    for d in docs {
        let text = d
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| "document.text must be a string".to_string())?
            .to_string();
        let emb_val = d
            .get("embedding")
            .ok_or_else(|| "document.embedding is required".to_string())?;
        let emb = parse_number_vec(emb_val, "document.embedding").map_err(|e| e.message)?;
        if let Some(fd) = first_dim {
            if emb.len() != fd {
                return Err("Embedding dimension mismatch within upsert batch".to_string());
            }
        } else {
            first_dim = Some(emb.len());
        }
        let id = opt_str(d, "id")
            .map_err(|e| e.message)?
            .map(str::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let metadata = opt_obj(d, "metadata")
            .map_err(|e| e.message)?
            .cloned()
            .map(Value::Object)
            .unwrap_or_else(|| json!({}));
        let norm = l2_norm(&emb);
        let bytes = vector_doc_bytes(&id, &text, &emb, &metadata);
        parsed_docs.push(StoredVectorDoc {
            id,
            text,
            embedding: emb,
            norm,
            metadata,
            bytes,
        });
    }
    let dim = first_dim.unwrap_or(0);
    let mut store = global_vector_store().lock().expect("vector store lock");
    store
        .buckets
        .retain(|_, b| b.used_at.elapsed() <= IN_MEMORY_IDLE_TTL);

    let mut by_id: HashMap<String, StoredVectorDoc> = HashMap::new();
    let mut id_order: Vec<String> = Vec::new();
    if let Some(existing) = store.buckets.get(&bucket_key) {
        if let Some(first) = existing.docs.first() {
            if first.embedding.len() != dim {
                return Err(format!(
                    "Embedding dimension {dim} does not match existing bucket dimension {}",
                    first.embedding.len()
                ));
            }
        }
        for ed in &existing.docs {
            id_order.push(ed.id.clone());
            by_id.insert(ed.id.clone(), ed.clone());
        }
    }
    let mut upserted_ids = Vec::with_capacity(parsed_docs.len());
    for pd in parsed_docs {
        upserted_ids.push(pd.id.clone());
        if !by_id.contains_key(&pd.id) {
            id_order.push(pd.id.clone());
        }
        by_id.insert(pd.id.clone(), pd);
    }
    if id_order.len() > settings().vector_store_cap {
        return Err(format!(
            "In-memory vector store cap exceeded ({} docs per org/namespace). Current bucket would reach {}. Use pgvector for large corpora or reduce the namespace size.",
            settings().vector_store_cap,
            id_order.len()
        ));
    }
    let updated: Vec<StoredVectorDoc> = id_order
        .into_iter()
        .filter_map(|id| by_id.remove(&id))
        .collect();
    let total_bytes: usize = updated.iter().map(|d| d.bytes).sum();
    if total_bytes > settings().vector_max_bytes / 4 {
        return Err(format!(
            "The in-memory vector store holds at most {} MB for an organization, and this namespace would need {} MB. Use pgvector.",
            settings().vector_max_bytes / 4 / 1024 / 1024,
            (total_bytes + 1024 * 1024 - 1) / (1024 * 1024)
        ));
    }
    let other_bytes: usize = store
        .buckets
        .iter()
        .filter(|(k, _)| !k.starts_with(&org_prefix))
        .map(|(_, b)| b.bytes)
        .sum();
    if other_bytes + total_bytes > settings().vector_max_bytes {
        return Err(
            "The in-memory vector store of this worker is full. Try again later, or use pgvector."
                .to_string(),
        );
    }
    store.seq += 1;
    let next_seq = store.seq;
    store.buckets.insert(
        bucket_key,
        VectorBucket {
            docs: updated,
            bytes: total_bytes,
            used_at: Instant::now(),
            order_seq: next_seq,
        },
    );
    // Per-org LRU eviction.
    loop {
        let mut org_keys: Vec<(u64, String)> = store
            .buckets
            .iter()
            .filter(|(k, _)| k.starts_with(&org_prefix))
            .map(|(k, b)| (b.order_seq, k.clone()))
            .collect();
        let org_bytes: usize = store
            .buckets
            .iter()
            .filter(|(k, _)| k.starts_with(&org_prefix))
            .map(|(_, b)| b.bytes)
            .sum();
        if org_keys.len() <= settings().vector_buckets_per_org
            && (org_keys.len() <= 1 || org_bytes <= settings().vector_max_bytes / 4)
        {
            break;
        }
        org_keys.sort_by_key(|(s, _)| *s);
        if let Some((_, oldest)) = org_keys.first() {
            store.buckets.remove(oldest);
        } else {
            break;
        }
    }
    Ok(upserted_ids)
}

#[allow(clippy::too_many_arguments)]
pub async fn vector_search_query_pgvector(
    organization_id: &str,
    table_name: &str,
    namespace: &str,
    query_vector: &[f64],
    top_k: usize,
    metadata_filter: Option<&Value>,
    pg_creds: &HashMap<String, String>,
    allow_private_ips: bool,
    extra_ca_cert_der: Option<&[u8]>,
    cancel_rx: Option<watch::Receiver<bool>>,
    witness: &EffectWitness,
) -> Result<Vec<VectorSearchMatch>, String> {
    if !is_safe_table_name(table_name) {
        return Err(format!(
            "tableName \"{table_name}\" is invalid. Only letters, digits and underscores are allowed (must start with a letter or underscore)."
        ));
    }
    if organization_id.is_empty() {
        return Err("pgvector: organizationId is required".to_string());
    }
    if query_vector.is_empty() {
        return Err("queryVector must be a non-empty number array".to_string());
    }
    let base_pg = PostgresQueryParams {
        host: pg_creds.get("host").cloned().unwrap_or_default(),
        port: pg_creds
            .get("port")
            .and_then(|s| s.parse().ok())
            .unwrap_or(5432),
        database: pg_creds.get("database").cloned().unwrap_or_default(),
        user: pg_creds
            .get("username")
            .or_else(|| pg_creds.get("user"))
            .cloned()
            .unwrap_or_default(),
        password: pg_creds.get("password").cloned().unwrap_or_default(),
        ssl: pg_creds
            .get("ssl")
            .is_some_and(|s| s == "require" || s == "true"),
        allow_private_ips,
        extra_ca_cert_der: extra_ca_cert_der.map(|b| b.to_vec()),
        row_cap: PGVECTOR_UPSERT_CAP,
        cancel_rx,
        timeout_ms: settings().pgvector_statement_timeout_ms,
        connect_timeout_ms: Some(settings().pgvector_connect_timeout_ms),
        ..PostgresQueryParams::default()
    };

    // Probe pgvector extension first.
    let probe = run_postgres_query(
        &PostgresQueryParams {
            sql: "SELECT extname FROM pg_extension WHERE extname='vector'".to_string(),
            operation: "query".to_string(),
            ..base_pg.clone()
        },
        witness,
    )
    .await
    .map_err(|e| e.to_string())?;
    let probe_val: Value = probe.to_value();
    let has_ext = probe_val
        .get("rowCount")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0);
    if !has_ext {
        return Err(
            "pgvector extension is not installed on this Postgres instance. Install with: CREATE EXTENSION vector;"
                .to_string(),
        );
    }

    let lit = to_vector_literal(query_vector);
    let (sql, params) = if let Some(filter) = metadata_filter {
        (
            format!(
                "SELECT id, text, metadata, 1 - (embedding <=> $1::vector) AS score FROM \"{table_name}\" WHERE organization_id = $2 AND namespace = $3 AND metadata @> $5::jsonb ORDER BY embedding <=> $1::vector LIMIT $4"
            ),
            vec![
                Value::String(lit),
                Value::String(organization_id.to_string()),
                Value::String(namespace.to_string()),
                Value::from(top_k as i64),
                Value::String(serde_json::to_string(filter).unwrap_or_else(|_| "{}".into())),
            ],
        )
    } else {
        (
            format!(
                "SELECT id, text, metadata, 1 - (embedding <=> $1::vector) AS score FROM \"{table_name}\" WHERE organization_id = $2 AND namespace = $3 ORDER BY embedding <=> $1::vector LIMIT $4"
            ),
            vec![
                Value::String(lit),
                Value::String(organization_id.to_string()),
                Value::String(namespace.to_string()),
                Value::from(top_k as i64),
            ],
        )
    };
    let res = run_postgres_query(
        &PostgresQueryParams {
            sql,
            operation: "query".to_string(),
            parameters: params,
            ..base_pg
        },
        witness,
    )
    .await
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("relation") && msg.contains("does not exist") {
            format!("Vector table '{table_name}' not found. Run schema setup. See spec.")
        } else {
            msg
        }
    })?;
    let res_val: Value = res.to_value();
    let rows = res_val
        .get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(rows
        .into_iter()
        .map(|r| VectorSearchMatch {
            id: r
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            text: r
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            score: r.get("score").and_then(Value::as_f64).unwrap_or(0.0),
            metadata: r.get("metadata").cloned().filter(|v| !v.is_null()),
        })
        .collect())
}

pub async fn run_vector_search(
    inputs: &Value,
    ctx: &R2aStepContext<'_>,
) -> Result<Value, R2aStepError> {
    let provider = req_str(inputs, "provider")?;
    if provider != "pgvector" && provider != "inMemory" {
        return Err(R2aStepError::plain("provider must be pgvector or inMemory"));
    }
    let operation = req_str(inputs, "operation")?;
    if operation != "query" && operation != "upsert" {
        return Err(R2aStepError::plain("operation must be query or upsert"));
    }
    let _pg_conn_check = opt_str(inputs, "postgresConnection")?;
    let table_name = opt_str(inputs, "tableName")?.unwrap_or("kineticflux_vectors");
    let namespace = opt_str(inputs, "namespace")?.unwrap_or("default");
    let top_k = require_int_in_range(inputs, "topK", 4, 1, 100)? as usize;
    let metadata_filter = opt_obj(inputs, "metadataFilter")?.map(|m| Value::Object(m.clone()));
    let metadata_filter = metadata_filter.as_ref();
    // Validate schema-level constraints matching vector-search.component.ts inputSchema.
    if operation == "query" {
        let qv_val = inputs
            .get("queryVector")
            .ok_or_else(|| R2aStepError::plain("queryVector is required for operation=query"))?;
        let qv = parse_number_vec(qv_val, "queryVector")?;
        if qv.is_empty() {
            return Err(R2aStepError::plain("queryVector is required for operation=query"));
        }
    } else if let Some(qv_val) = inputs.get("queryVector") {
        let _ = parse_number_vec(qv_val, "queryVector")?;
    }
    if operation == "upsert" {
        let docs_arr = inputs
            .get("documents")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                R2aStepError::plain("documents must contain at least one entry for operation=upsert")
            })?;
        if docs_arr.len() > PGVECTOR_UPSERT_CAP {
            return Err(R2aStepError::plain(format!(
                "documents: max {PGVECTOR_UPSERT_CAP} per upsert call"
            )));
        }
    } else if let Some(docs_val) = inputs.get("documents") {
        let docs_arr = docs_val
            .as_array()
            .ok_or_else(|| R2aStepError::plain("documents must be an array"))?;
        if docs_arr.len() > PGVECTOR_UPSERT_CAP {
            return Err(R2aStepError::plain(format!(
                "documents: max {PGVECTOR_UPSERT_CAP} per upsert call"
            )));
        }
    }

    if provider == "inMemory" {
        if operation == "query" {
            let qv_val = inputs
                .get("queryVector")
                .ok_or_else(|| R2aStepError::plain("queryVector must be a non-empty number array"))?;
            let qv = parse_number_vec(qv_val, "queryVector")?;
            let raw_matches = vector_search_query_in_memory(
                ctx.organization_id,
                namespace,
                &qv,
                top_k,
                metadata_filter,
            )
            .map_err(R2aStepError::plain)?;
            let matches: Vec<Value> = raw_matches
                .into_iter()
                .map(|m| {
                    json!({
                        "id": m.id,
                        "text": m.text,
                        "metadata": m.metadata.unwrap_or_else(|| json!({})),
                        "score": vector_search_score_json(m.score),
                    })
                })
                .collect();
            let count = matches.len();
            return Ok(json!({ "matches": matches, "count": count, "upsertedIds": [] }));
        }

        // upsert
        let docs_val = inputs
            .get("documents")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| R2aStepError::plain("documents must contain at least one entry"))?;
        let upserted_ids =
            vector_search_upsert_in_memory(ctx.organization_id, namespace, docs_val)
                .map_err(R2aStepError::plain)?;
        let count = upserted_ids.len();
        return Ok(json!({ "matches": [], "count": count, "upsertedIds": upserted_ids }));
    }

    if provider != "pgvector" {
        return Err(R2aStepError::plain(format!(
            "Unsupported vector-search provider: {provider}"
        )));
    }
    if !is_safe_table_name(table_name) {
        return Err(R2aStepError::plain(format!(
            "tableName \"{table_name}\" is invalid. Only letters, digits and underscores are allowed (must start with a letter or underscore)."
        )));
    }
    if ctx.organization_id.is_empty() {
        return Err(R2aStepError::plain("pgvector: organizationId is required"));
    }
    let conn_id = inputs
        .get("postgresConnection")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            R2aStepError::plain("Postgres connection is required when provider is pgvector.")
        })?;
    let c = ctx
        .creds
        .get(conn_id)
        .ok_or_else(|| R2aStepError::plain(format!("missing postgres credentials for {conn_id}")))?;
    let base_pg = PostgresQueryParams {
        host: c.get("host").cloned().unwrap_or_default(),
        port: c.get("port").and_then(|s| s.parse().ok()).unwrap_or(5432),
        database: c.get("database").cloned().unwrap_or_default(),
        user: c
            .get("username")
            .or_else(|| c.get("user"))
            .cloned()
            .unwrap_or_default(),
        password: c.get("password").cloned().unwrap_or_default(),
        ssl: c.get("ssl").is_some_and(|s| s == "require" || s == "true"),
        allow_private_ips: ctx.allow_private_ips,
        extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
        row_cap: PGVECTOR_UPSERT_CAP,
        cancel_rx: ctx.cancel_rx.clone(),
        timeout_ms: settings().pgvector_statement_timeout_ms,
        connect_timeout_ms: Some(settings().pgvector_connect_timeout_ms),
        ..PostgresQueryParams::default()
    };

    if operation == "query" {
        let qv_val = inputs
            .get("queryVector")
            .ok_or_else(|| R2aStepError::plain("queryVector must be a non-empty number array"))?;
        let qv = parse_number_vec(qv_val, "queryVector")?;
        let raw_matches = vector_search_query_pgvector(
            ctx.organization_id,
            table_name,
            namespace,
            &qv,
            top_k,
            metadata_filter,
            c,
            ctx.allow_private_ips,
            ctx.extra_ca_cert_der,
            ctx.cancel_rx.clone(),
            ctx.witness,
        )
        .await
        .map_err(R2aStepError::plain)?;
        let matches: Vec<Value> = raw_matches
            .into_iter()
            .map(|m| {
                json!({
                    "id": m.id,
                    "text": m.text,
                    "metadata": m.metadata.unwrap_or_else(|| json!({})),
                    "score": m.score,
                })
            })
            .collect();
        let count = matches.len();
        return Ok(json!({ "matches": matches, "count": count, "upsertedIds": [] }));
    }

    // Probe pgvector extension before upsert (query path probes inside vector_search_query_pgvector).
    let probe = run_postgres_query(
        &PostgresQueryParams {
            sql: "SELECT extname FROM pg_extension WHERE extname='vector'".to_string(),
            operation: "query".to_string(),
            ..base_pg.clone()
        },
        ctx.witness,
    )
    .await
    .map_err(|e| R2aStepError::plain(e.to_string()))?;
    let probe_val: Value = probe.to_value();
    let has_ext = probe_val
        .get("rowCount")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0);
    if !has_ext {
        return Err(R2aStepError::plain(
            "pgvector extension is not installed on this Postgres instance. Install with: CREATE EXTENSION vector;",
        ));
    }

    // pgvector upsert
    let docs_val = inputs
        .get("documents")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| R2aStepError::plain("documents must contain at least one entry"))?;
    if docs_val.len() > PGVECTOR_UPSERT_CAP {
        return Err(R2aStepError::plain(format!(
            "pgvector upsert: batch too large ({} docs). Max is {PGVECTOR_UPSERT_CAP} per call. Split into smaller batches using a Loop component.",
            docs_val.len()
        )));
    }
    let mut first_dim: Option<usize> = None;
    let mut placeholders = Vec::with_capacity(docs_val.len());
    let mut params = Vec::with_capacity(docs_val.len() * 6);
    let mut idx = 1usize;
    for d in docs_val {
        let text = d
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| R2aStepError::plain("document.text must be a string"))?
            .to_string();
        let emb_val = d
            .get("embedding")
            .ok_or_else(|| R2aStepError::plain("document.embedding is required"))?;
        let emb = parse_number_vec(emb_val, "document.embedding")?;
        if let Some(fd) = first_dim {
            if emb.len() != fd {
                return Err(R2aStepError::plain(
                    "Embedding dimension mismatch within upsert batch",
                ));
            }
        } else {
            first_dim = Some(emb.len());
        }
        let id = d
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let meta = d.get("metadata").cloned().unwrap_or_else(|| json!({}));
        placeholders.push(format!(
            "(${}, ${}, ${}, ${}, ${}::vector, ${}::jsonb)",
            idx,
            idx + 1,
            idx + 2,
            idx + 3,
            idx + 4,
            idx + 5
        ));
        idx += 6;
        params.push(Value::String(id));
        params.push(Value::String(ctx.organization_id.to_string()));
        params.push(Value::String(namespace.to_string()));
        params.push(Value::String(text));
        params.push(Value::String(to_vector_literal(&emb)));
        params.push(Value::String(
            serde_json::to_string(&meta).unwrap_or_else(|_| "{}".into()),
        ));
    }
    let sql = format!(
        "INSERT INTO \"{table_name}\" (id, organization_id, namespace, text, embedding, metadata) VALUES {} ON CONFLICT (organization_id, id) DO UPDATE SET text = EXCLUDED.text, embedding = EXCLUDED.embedding, metadata = EXCLUDED.metadata, namespace = EXCLUDED.namespace RETURNING id",
        placeholders.join(", ")
    );
    let res = run_postgres_query(
        &PostgresQueryParams {
            sql,
            operation: "query".to_string(),
            parameters: params,
            ..base_pg
        },
        ctx.witness,
    )
    .await
    .map_err(|e| R2aStepError::plain(e.to_string()))?;
    let res_val: Value = res.to_value();
    let upserted_ids: Vec<Value> = res_val
        .get("rows")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|r| r.get("id").cloned())
                .collect()
        })
        .unwrap_or_default();
    let count = upserted_ids.len();
    Ok(json!({ "matches": [], "count": count, "upsertedIds": upserted_ids }))
}

// ── Top-level dispatcher ─────────────────────────────────────────────────────

pub async fn dispatch_r2a_step(
    component_id: &str,
    inputs: &Value,
    ctx: &R2aStepContext<'_>,
) -> Result<Value, R2aStepError> {
    match component_id {
        CREATE_FILE_ID => run_create_file(inputs),
        RECORD_ARTIFACT_ID => run_record_artifact(inputs, ctx).await,
        FILE_DOWNLOAD_ID => run_file_download(inputs, ctx).await,
        FILE_UPLOAD_ID => run_file_upload(inputs, ctx).await,
        XML_PARSE_ID => run_xml_parse(inputs),
        API_POLLER_ID => run_api_poller(inputs, ctx).await,
        VECTOR_SEARCH_ID => run_vector_search(inputs, ctx).await,
        other => Err(R2aStepError::plain(format!("unknown R2a step: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_in_the_filter_of_a_vector_search_has_no_form() {
        let data: Value = serde_json::from_str(r#"{"page": 1, "score": 0.5, "tags": [1, 2.0], "flag": true}"#).unwrap();
        for (filter, found) in [(r#"{"page": 1.0}"#, true), (r#"{"page": 1}"#, true), (r#"{"page": "1"}"#, false), (r#"{"tags": [2]}"#, true), (r#"{"tags": [3]}"#, false), (r#"{"score": 5e-1}"#, true), (r#"{"flag": 1}"#, false)] {
            assert_eq!(jsonb_contains(&data, &serde_json::from_str(filter).unwrap()), found, "{filter}");
        }
    }
}
