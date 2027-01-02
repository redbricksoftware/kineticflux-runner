use std::ffi::{c_char, c_int, c_void, CStr};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pdfium_render::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

unsafe extern "C" {
    fn kf_vips_resize(
        in_buf: *const u8,
        in_len: usize,
        req_width: i32,
        req_height: i32,
        format_code: i32,
        fit_code: i32,
        quality: i32,
        max_pixels: u64,
        timeout_seconds: i32,
        max_output_bytes: usize,
        out_buf: *mut *mut u8,
        out_len: *mut usize,
        out_width: *mut i32,
        out_height: *mut i32,
        out_format: *mut *mut c_char,
        out_err: *mut *mut c_char,
    ) -> c_int;
    fn kf_vips_free(ptr: *mut c_void);
}

const MAX_HEADER_BYTES: usize = 1024 * 1024;
const MAX_ERROR_CHARS: usize = 2_000;

#[derive(Debug, Deserialize)]
struct RequestHeader {
    op: String,
    #[allow(dead_code)]
    #[serde(default)]
    params: Value,
    max_output_bytes: usize,
    max_rss_bytes: u64,
    orphan_timeout_ms: u64,
}

#[derive(Debug, Serialize)]
struct ResponseHeader {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    meta: Value,
}

#[cfg(target_os = "macos")]
fn current_rss_bytes() -> u64 {
    unsafe {
        let mut info: libc::mach_task_basic_info = std::mem::zeroed();
        let mut count = (std::mem::size_of::<libc::mach_task_basic_info>()
            / std::mem::size_of::<libc::natural_t>()) as libc::mach_msg_type_number_t;
        #[allow(deprecated)]
        let task = libc::mach_task_self();
        let kr = libc::task_info(
            task,
            libc::MACH_TASK_BASIC_INFO,
            (&mut info as *mut libc::mach_task_basic_info).cast(),
            &mut count,
        );
        if kr == libc::KERN_SUCCESS {
            info.resident_size as u64
        } else {
            0
        }
    }
}

#[cfg(target_os = "linux")]
fn current_rss_bytes() -> u64 {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let mut parts = statm.split_whitespace();
    let _size = parts.next();
    let Some(resident_pages) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return 0;
    };
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        0
    } else {
        resident_pages.saturating_mul(page_size as u64)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn current_rss_bytes() -> u64 {
    0
}

fn spawn_watchdog(done: Arc<AtomicBool>, max_rss_bytes: u64, orphan_timeout_ms: u64) {
    let start = Instant::now();
    let deadline = Duration::from_millis(orphan_timeout_ms.max(1_000));
    std::thread::Builder::new()
        .name("kf-native-watchdog".to_string())
        .spawn(move || {
            while !done.load(Ordering::Acquire) {
                if max_rss_bytes > 0 && current_rss_bytes() > max_rss_bytes {
                    eprintln!("it needs more than {} MB of memory", max_rss_bytes / 1024 / 1024);
                    unsafe {
                        libc::kill(libc::getpid(), libc::SIGKILL);
                    }
                }
                if start.elapsed() >= deadline {
                    unsafe {
                        libc::kill(libc::getpid(), libc::SIGKILL);
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
        .ok();
}

fn read_frame() -> Result<(RequestHeader, Vec<u8>), String> {
    let mut stdin = io::stdin().lock();
    let mut hdr_len_buf = [0u8; 4];
    stdin
        .read_exact(&mut hdr_len_buf)
        .map_err(|e| format!("read header len: {e}"))?;
    let hdr_len = u32::from_be_bytes(hdr_len_buf) as usize;
    if hdr_len == 0 || hdr_len > MAX_HEADER_BYTES {
        return Err(format!("invalid header length: {hdr_len}"));
    }
    let mut hdr_buf = vec![0u8; hdr_len];
    stdin
        .read_exact(&mut hdr_buf)
        .map_err(|e| format!("read header: {e}"))?;
    let hdr: RequestHeader =
        serde_json::from_slice(&hdr_buf).map_err(|e| format!("parse header: {e}"))?;

    let mut pay_len_buf = [0u8; 4];
    stdin
        .read_exact(&mut pay_len_buf)
        .map_err(|e| format!("read payload len: {e}"))?;
    let pay_len = u32::from_be_bytes(pay_len_buf) as usize;
    let mut payload = vec![0u8; pay_len];
    stdin
        .read_exact(&mut payload)
        .map_err(|e| format!("read payload: {e}"))?;

    Ok((hdr, payload))
}

fn write_response(hdr: &ResponseHeader, payload: &[u8]) -> io::Result<()> {
    let hdr_bytes = serde_json::to_vec(hdr)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&(hdr_bytes.len() as u32).to_be_bytes())?;
    stdout.write_all(&hdr_bytes)?;
    stdout.write_all(&(payload.len() as u32).to_be_bytes())?;
    stdout.write_all(payload)?;
    stdout.flush()
}

fn bind_pdfium() -> Result<Pdfium, String> {
    if let Ok(explicit) = std::env::var("KF_PDFIUM_LIB_PATH") {
        let dir = PathBuf::from(explicit.trim());
        let lib_path = Pdfium::pdfium_platform_library_name_at_path(&dir);
        if let Ok(bindings) = Pdfium::bind_to_library(&lib_path) {
            return Ok(Pdfium::new(bindings));
        }
        if let Ok(bindings) = Pdfium::bind_to_library(&dir) {
            return Ok(Pdfium::new(bindings));
        }
        return Err(format!("failed to load PDFium library from {}", dir.display()));
    }
    let bindings = Pdfium::bind_to_system_library()
        .map_err(|e| format!("failed to load PDFium library (set KF_PDFIUM_LIB_PATH): {e}"))?;
    Ok(Pdfium::new(bindings))
}

fn extract_pdf_text(pdf_bytes: &[u8], max_output_bytes: usize) -> Result<String, String> {
    let pdfium = bind_pdfium()?;
    let document = match pdfium.load_pdf_from_byte_slice(pdf_bytes, None) {
        Ok(doc) => doc,
        Err(PdfiumError::PdfiumLibraryInternalError(PdfiumInternalError::PasswordError)) => {
            return Err("The PDF is encrypted and needs a password".to_string());
        }
        Err(PdfiumError::PdfiumLibraryInternalError(PdfiumInternalError::FormatError)) => {
            return Err("PDF extraction failed: the file is damaged, or it is not a PDF".to_string());
        }
        Err(e) => {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("password") {
                return Err("The PDF is encrypted and needs a password".to_string());
            }
            return Err(format!("PDF extraction failed: {msg}"));
        }
    };

    let mut out = String::new();
    for (idx, page) in document.pages().iter().enumerate() {
        let raw_text = page
            .text()
            .map_err(|e| format!("PDF text read failed on page {}: {e}", idx + 1))?
            .all();
        // Match Node pdf-parse (pageJoiner: ''): normalize CRLF/CR to LF and end every
        // page with `\n\n` (including empty pages).
        let normalized = raw_text.replace("\r\n", "\n").replace('\r', "\n");
        out.push_str(&normalized);
        out.push_str("\n\n");
        if out.len() > max_output_bytes {
            return Err(format!(
                "Extracted text exceeds {} MB cap",
                max_output_bytes / (1024 * 1024)
            ));
        }
    }
    Ok(out)
}

fn image_resize(
    input_bytes: &[u8],
    params: &Value,
    max_output_bytes: usize,
) -> Result<(Value, Vec<u8>), String> {
    let req_width = params
        .get("width")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;
    let req_height = params
        .get("height")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;
    let format_str = params
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or("jpeg");
    let format_code = match format_str {
        "jpeg" => 0,
        "png" => 1,
        "webp" => 2,
        "avif" => 3,
        other => return Err(format!("Unsupported output format: {other}")),
    };
    let fit_str = params
        .get("fit")
        .and_then(|v| v.as_str())
        .unwrap_or("cover");
    let fit_code = match fit_str {
        "cover" => 0,
        "contain" => 1,
        "fill" => 2,
        "inside" => 3,
        "outside" => 4,
        other => return Err(format!("Unsupported fit mode: {other}")),
    };
    let quality = params
        .get("quality")
        .and_then(|v| v.as_i64())
        .unwrap_or(80) as i32;
    let max_pixels = params
        .get("max_pixels")
        .and_then(|v| v.as_u64())
        .unwrap_or(64_000_000);
    let timeout_seconds = params
        .get("timeout_seconds")
        .and_then(|v| v.as_i64())
        .unwrap_or(60) as i32;

    let mut out_buf: *mut u8 = std::ptr::null_mut();
    let mut out_len: usize = 0;
    let mut out_width: i32 = 0;
    let mut out_height: i32 = 0;
    let mut out_format: *mut c_char = std::ptr::null_mut();
    let mut out_err: *mut c_char = std::ptr::null_mut();

    let rc = unsafe {
        kf_vips_resize(
            input_bytes.as_ptr(),
            input_bytes.len(),
            req_width,
            req_height,
            format_code,
            fit_code,
            quality,
            max_pixels,
            timeout_seconds,
            max_output_bytes,
            &mut out_buf,
            &mut out_len,
            &mut out_width,
            &mut out_height,
            &mut out_format,
            &mut out_err,
        )
    };

    if rc != 0 {
        let msg = if !out_err.is_null() {
            let s = unsafe { CStr::from_ptr(out_err) }
                .to_string_lossy()
                .into_owned();
            unsafe { kf_vips_free(out_err.cast()) };
            s
        } else {
            "Image resize failed".to_string()
        };
        if !out_buf.is_null() {
            unsafe { kf_vips_free(out_buf.cast()) };
        }
        if !out_format.is_null() {
            unsafe { kf_vips_free(out_format.cast()) };
        }
        return Err(msg);
    }

    let bytes = if out_len > 0 && !out_buf.is_null() {
        let slice = unsafe { std::slice::from_raw_parts(out_buf, out_len) };
        let v = slice.to_vec();
        unsafe { kf_vips_free(out_buf.cast()) };
        v
    } else {
        if !out_buf.is_null() {
            unsafe { kf_vips_free(out_buf.cast()) };
        }
        Vec::new()
    };

    let format = if !out_format.is_null() {
        let s = unsafe { CStr::from_ptr(out_format) }
            .to_string_lossy()
            .into_owned();
        unsafe { kf_vips_free(out_format.cast()) };
        s
    } else {
        format_str.to_string()
    };
    if !out_err.is_null() {
        unsafe { kf_vips_free(out_err.cast()) };
    }

    let meta = json!({
        "width": out_width,
        "height": out_height,
        "format": format,
    });
    Ok((meta, bytes))
}

fn main() {
    let (hdr, payload) = match read_frame() {
        Ok(v) => v,
        Err(e) => {
            let clipped: String = e.chars().take(MAX_ERROR_CHARS).collect();
            let _ = write_response(
                &ResponseHeader {
                    ok: false,
                    error: Some(clipped),
                    meta: Value::Null,
                },
                &[],
            );
            std::process::exit(1);
        }
    };

    let done = Arc::new(AtomicBool::new(false));
    spawn_watchdog(Arc::clone(&done), hdr.max_rss_bytes, hdr.orphan_timeout_ms);

    let result = match hdr.op.as_str() {
        "pdf_extract" => {
            extract_pdf_text(&payload, hdr.max_output_bytes).map(|t| (Value::Null, t.into_bytes()))
        }
        "html_extract" => kf_documents::html_to_text(&String::from_utf8_lossy(&payload), hdr.max_output_bytes)
            .map(|text| (Value::Null, text.into_bytes())),
        "docx_extract" => {
            kf_documents::docx_to_text(&payload, hdr.max_output_bytes).map(|text| (Value::Null, text.into_bytes()))
        }
        "image_resize" => image_resize(&payload, &hdr.params, hdr.max_output_bytes),
        other => Err(format!("unsupported helper operation: {other}")),
    };

    done.store(true, Ordering::Release);

    match result {
        Ok((meta, bytes)) => {
            if write_response(
                &ResponseHeader {
                    ok: true,
                    error: None,
                    meta,
                },
                &bytes,
            )
            .is_err()
            {
                std::process::exit(1);
            }
        }
        Err(e) => {
            let clipped: String = e.chars().take(MAX_ERROR_CHARS).collect();
            let _ = write_response(
                &ResponseHeader {
                    ok: false,
                    error: Some(clipped),
                    meta: Value::Null,
                },
                &[],
            );
            std::process::exit(1);
        }
    }
}
