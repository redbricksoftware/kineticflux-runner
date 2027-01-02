use std::path::PathBuf;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{watch, Semaphore};

pub const DOCUMENT_EXTRACT_TIMEOUT_MS: u64 = 30_000;
pub const IMAGE_RESIZE_TIMEOUT_MS: u64 = 60_000;
pub const HELPER_ORPHAN_GRACE_MS: u64 = 2_000;
pub const DEFAULT_HELPER_MAX_RSS_BYTES: u64 = 900 * 1024 * 1024;
pub const MAX_HELPER_HEADER_BYTES: usize = 1024 * 1024;
pub const MAX_HELPER_STDERR_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct NativeHelperHeader {
    pub op: String,
    pub params: Value,
    pub max_output_bytes: usize,
    pub max_rss_bytes: u64,
    pub orphan_timeout_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NativeHelperResponseHeader {
    pub ok: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub meta: Value,
}

#[derive(Debug, Clone)]
pub struct NativeHelperRequest {
    pub op: String,
    pub params: Value,
    pub payload: Vec<u8>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub max_rss_bytes: u64,
    pub cancel_rx: Option<watch::Receiver<bool>>,
}

#[derive(Debug, Clone)]
pub struct NativeHelperResponse {
    pub meta: Value,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NativeHelperError {
    pub message: String,
    pub cancelled: bool,
    pub timed_out: bool,
}

impl std::fmt::Display for NativeHelperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for NativeHelperError {}

pub fn current_vendor_platform() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "mac-arm64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-arm64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        "unsupported"
    }
}

pub fn resolve_native_helper_bin() -> Result<PathBuf, NativeHelperError> {
    if let Ok(explicit) = std::env::var("KF_NATIVE_HELPER_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }

    let exe_name = if cfg!(windows) {
        "kf-native-helper.exe"
    } else {
        "kf-native-helper"
    };

    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
            // Cargo integration tests live under `target/<profile>/deps/`.
            if let Some(parent) = dir.parent() {
                let up = parent.join(exe_name);
                if up.is_file() {
                    return Ok(up);
                }
            }
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(ws_root) = manifest_dir.parent().and_then(|p| p.parent()) {
        for profile in ["debug", "release"] {
            let cand = ws_root.join("target").join(profile).join(exe_name);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }

    Err(NativeHelperError {
        message: "Text extraction helper binary `kf-native-helper` not found (set KF_NATIVE_HELPER_BIN or build kf-native-helper)".to_string(),
        cancelled: false,
        timed_out: false,
    })
}

pub fn resolve_pdfium_lib_dir() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("KF_PDFIUM_LIB_PATH") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let platform = current_vendor_platform();
    let rel = PathBuf::from("vendor").join("pdfium").join(platform).join("lib");
    if let Ok(cur) = std::env::current_exe() {
        let mut dir = cur.parent();
        for _ in 0..5 {
            if let Some(d) = dir {
                let cand = d.join(&rel);
                if cand.is_dir() {
                    return Some(cand);
                }
                dir = d.parent();
            }
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(ws_root) = manifest_dir.parent().and_then(|p| p.parent()) {
        let cand = ws_root.join(&rel);
        if cand.is_dir() {
            return Some(cand);
        }
    }
    None
}

async fn wait_cancel(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Spawn a fresh, isolated, stoppable `kf-native-helper` child process for one native
/// document/image operation (reused by both PDFium in Job 2 and libvips in Job 3).
/// Guarantees:
/// - `kill_on_drop(true)` prevents orphan processes.
/// - Timeout and `cancel_rx` immediately `start_kill()` + `wait()` the child.
/// - Crashes/signals/bad output return a clean `Err` without affecting the worker process.
pub async fn run_native_helper(
    req: NativeHelperRequest,
) -> Result<NativeHelperResponse, NativeHelperError> {
    let op_label = match req.op.as_str() {
        "pdf_extract" | "html_extract" | "docx_extract" => "Text extraction",
        "image_resize" => "Image resize",
        _ => "The native helper",
    };
    if req.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(NativeHelperError {
            message: format!("{op_label} aborted"),
            cancelled: true,
            timed_out: false,
        });
    }

    let bin = resolve_native_helper_bin()?;
    let mut cmd = Command::new(&bin);
    // Security: start native helpers with an empty environment so worker secrets
    // (API keys, database passwords, signing keys) are never inherited by PDFium/libvips.
    // Matches Node `renderHost.ts:childEnv()`: only pass `TZ` and `SYSTEMROOT`, plus
    // `KF_PDFIUM_LIB_PATH` exclusively for `pdf_extract`.
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for key in ["TZ", "SYSTEMROOT"] {
        if let Ok(val) = std::env::var(key) {
            if !val.is_empty() {
                cmd.env(key, val);
            }
        }
    }
    if req.op == "pdf_extract" {
        if let Some(pdfium_dir) = resolve_pdfium_lib_dir() {
            cmd.env("KF_PDFIUM_LIB_PATH", pdfium_dir);
        }
    }

    let mut child = cmd.spawn().map_err(|e| NativeHelperError {
        message: format!("failed to spawn native helper {}: {e}", bin.display()),
        cancelled: false,
        timed_out: false,
    })?;

    let mut stdin = child.stdin.take().ok_or_else(|| NativeHelperError {
        message: "native helper missing stdin pipe".to_string(),
        cancelled: false,
        timed_out: false,
    })?;
    let mut stdout = child.stdout.take().ok_or_else(|| NativeHelperError {
        message: "native helper missing stdout pipe".to_string(),
        cancelled: false,
        timed_out: false,
    })?;
    let stderr_drain = child.stderr.take().map(|mut se| {
        tokio::spawn(async move {
            let mut captured = Vec::new();
            let mut scratch = [0u8; 4096];
            loop {
                match se.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining = MAX_HELPER_STDERR_BYTES.saturating_sub(captured.len());
                        if remaining > 0 {
                            let take = n.min(remaining);
                            captured.extend_from_slice(&scratch[..take]);
                        }
                    }
                }
            }
            String::from_utf8_lossy(&captured).into_owned()
        })
    });

    let hdr = NativeHelperHeader {
        op: req.op.clone(),
        params: req.params,
        max_output_bytes: req.max_output_bytes,
        max_rss_bytes: req.max_rss_bytes,
        orphan_timeout_ms: req
            .timeout
            .as_millis()
            .saturating_add(HELPER_ORPHAN_GRACE_MS as u128) as u64,
    };
    let hdr_bytes = serde_json::to_vec(&hdr).map_err(|e| NativeHelperError {
        message: format!("serialize native helper header: {e}"),
        cancelled: false,
        timed_out: false,
    })?;
    let payload_len = req.payload.len();
    let max_out = req.max_output_bytes;

    let stderr_abort = stderr_drain.as_ref().map(|h| h.abort_handle());
    let io_fut = async move {
        // Send request frame: [u32 BE hdr_len][hdr JSON][u32 BE payload_len][payload]
        let hdr_len = u32::try_from(hdr_bytes.len()).map_err(|_| "helper header too large".to_string())?;
        let pay_len = u32::try_from(payload_len).map_err(|_| "helper payload too large".to_string())?;
        if let Err(e) = stdin.write_all(&hdr_len.to_be_bytes()).await {
            return Err(format!("write helper header len: {e}"));
        }
        if let Err(e) = stdin.write_all(&hdr_bytes).await {
            return Err(format!("write helper header: {e}"));
        }
        if let Err(e) = stdin.write_all(&pay_len.to_be_bytes()).await {
            return Err(format!("write helper payload len: {e}"));
        }
        if let Err(e) = stdin.write_all(&req.payload).await {
            return Err(format!("write helper payload: {e}"));
        }
        let _ = stdin.flush().await;
        drop(stdin);

        // Read response frame: [u32 BE hdr_len][hdr JSON][u32 BE payload_len][payload]
        let mut rh_len_buf = [0u8; 4];
        if let Err(e) = stdout.read_exact(&mut rh_len_buf).await {
            let err_txt = match stderr_drain {
                Some(handle) => {
                    match tokio::time::timeout(Duration::from_millis(250), handle).await {
                        Ok(Ok(s)) => s,
                        _ => String::new(),
                    }
                }
                None => String::new(),
            };
            let detail = err_txt.trim();
            return Err(if detail.is_empty() {
                format!("{op_label} failed: its process ended without an answer: {e}")
            } else {
                let clipped: String = detail.chars().take(2_000).collect();
                format!("{op_label} failed: {clipped}")
            });
        }
        if let Some(handle) = stderr_drain {
            handle.abort();
        }
        let rh_len = u32::from_be_bytes(rh_len_buf) as usize;
        if rh_len == 0 || rh_len > MAX_HELPER_HEADER_BYTES {
            return Err(format!("invalid native helper response header length: {rh_len}"));
        }
        let mut rh_buf = vec![0u8; rh_len];
        stdout
            .read_exact(&mut rh_buf)
            .await
            .map_err(|e| format!("read helper response header: {e}"))?;
        let resp_hdr: NativeHelperResponseHeader = serde_json::from_slice(&rh_buf)
            .map_err(|e| format!("parse helper response header: {e}"))?;

        let mut rp_len_buf = [0u8; 4];
        stdout
            .read_exact(&mut rp_len_buf)
            .await
            .map_err(|e| format!("read helper response payload len: {e}"))?;
        let rp_len = u32::from_be_bytes(rp_len_buf) as usize;
        if rp_len > max_out {
            return Err(format!(
                "Extracted output exceeds {} MB cap",
                max_out / (1024 * 1024)
            ));
        }
        let mut payload = vec![0u8; rp_len];
        stdout
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("read helper response payload: {e}"))?;

        if !resp_hdr.ok {
            let msg = resp_hdr
                .error
                .unwrap_or_else(|| "native helper reported failure".to_string());
            return Err(msg);
        }
        Ok(NativeHelperResponse {
            meta: resp_hdr.meta,
            payload,
        })
    };

    let res = if let Some(ref rx) = req.cancel_rx {
        let mut crx = rx.clone();
        tokio::select! {
            _ = wait_cancel(&mut crx) => {
                if let Some(h) = stderr_abort { h.abort(); }
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(NativeHelperError {
                    message: format!("{op_label} aborted"),
                    cancelled: true,
                    timed_out: false,
                });
            }
            r = tokio::time::timeout(req.timeout, io_fut) => match r {
                Ok(inner) => inner,
                Err(_) => {
                    if let Some(h) = stderr_abort { h.abort(); }
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    return Err(NativeHelperError {
                        message: format!(
                            "{op_label} stopped at the time limit of {} seconds",
                            req.timeout.as_secs()
                        ),
                        cancelled: false,
                        timed_out: true,
                    });
                }
            }
        }
    } else {
        match tokio::time::timeout(req.timeout, io_fut).await {
            Ok(inner) => inner,
            Err(_) => {
                if let Some(h) = stderr_abort { h.abort(); }
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(NativeHelperError {
                    message: format!(
                        "{op_label} stopped at the time limit of {} seconds",
                        req.timeout.as_secs()
                    ),
                    cancelled: false,
                    timed_out: true,
                });
            }
        }
    };

    let _ = child.wait().await;
    res.map_err(|message| NativeHelperError {
        message,
        cancelled: false,
        timed_out: false,
    })
}

/// How many documents are read at a time: each may need `DEFAULT_HELPER_MAX_RSS_BYTES`, besides the memory of the worker.
fn document_places() -> &'static Semaphore {
    static PLACES: OnceLock<Semaphore> = OnceLock::new();
    PLACES.get_or_init(|| {
        let is_small = crate::memory_budget::read_cgroup_memory_limit().is_some_and(|bytes| bytes < 6 * 1024 * 1024 * 1024);
        Semaphore::new(if is_small { 1 } else { 2 })
    })
}

/// The text of a document, read in a process of its own. `op`: `pdf_extract`, `docx_extract` or `html_extract`. The time
/// limit begins when the document has its place.
pub async fn run_document_extract(
    op: &str,
    document: Vec<u8>,
    max_output_bytes: usize,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<String, String> {
    let _place = match cancel_rx.clone() {
        Some(mut cancelled) => tokio::select! {
            place = document_places().acquire() => place,
            () = wait_cancel(&mut cancelled) => return Err("Text extraction aborted".to_string()),
        },
        None => document_places().acquire().await,
    }
    .map_err(|e| format!("Text extraction failed: {e}"))?;
    let resp = run_native_helper(NativeHelperRequest {
        op: op.to_string(),
        params: serde_json::json!({}),
        payload: document,
        timeout: Duration::from_millis(DOCUMENT_EXTRACT_TIMEOUT_MS),
        max_output_bytes,
        max_rss_bytes: DEFAULT_HELPER_MAX_RSS_BYTES,
        cancel_rx,
    })
    .await
    .map_err(|e| e.message)?;

    String::from_utf8(resp.payload).map_err(|e| format!("The text of the document is not valid UTF-8: {e}"))
}

#[derive(Debug, Clone)]
pub struct ImageResizeParams {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub format: String,
    pub fit: String,
    pub quality: u32,
    pub max_pixels: u64,
    pub timeout_seconds: u32,
}

#[derive(Debug, Clone)]
pub struct ImageResizeResult {
    pub bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub format: String,
}

/// Resize and/or convert raw image bytes using vendored libvips 1.3.5 inside `kf-native-helper`.
pub async fn run_image_resize(
    image_bytes: &[u8],
    params: &ImageResizeParams,
    max_output_bytes: usize,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<ImageResizeResult, String> {
    let timeout_ms = (params.timeout_seconds as u64).saturating_mul(1_000).max(1_000);
    let resp = run_native_helper(NativeHelperRequest {
        op: "image_resize".to_string(),
        params: serde_json::json!({
            "width": params.width.unwrap_or(0),
            "height": params.height.unwrap_or(0),
            "format": params.format,
            "fit": params.fit,
            "quality": params.quality,
            "max_pixels": params.max_pixels,
            "timeout_seconds": params.timeout_seconds,
        }),
        payload: image_bytes.to_vec(),
        timeout: Duration::from_millis(timeout_ms),
        max_output_bytes,
        max_rss_bytes: DEFAULT_HELPER_MAX_RSS_BYTES,
        cancel_rx,
    })
    .await
    .map_err(|e| e.message)?;

    let width = resp
        .meta
        .get("width")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "image resize helper missing width metadata".to_string())?
        as u32;
    let height = resp
        .meta
        .get("height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "image resize helper missing height metadata".to_string())?
        as u32;
    let format = resp
        .meta
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or(&params.format)
        .to_string();

    Ok(ImageResizeResult {
        bytes: resp.payload,
        width,
        height,
        format,
    })
}
