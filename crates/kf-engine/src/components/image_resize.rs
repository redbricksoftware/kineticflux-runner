use serde_json::{json, Value};
use tokio::sync::watch;

use crate::components::r2a_steps::{decode_file_handle, encode_file_handle};
use crate::native_helper::{run_image_resize as run_helper_image_resize, ImageResizeParams};

pub const CORE_IMAGE_RESIZE_ID: &str = "core.image-resize";
pub const CORE_IMAGE_RESIZE_VERSION: u64 = 2;

pub const HARD_INPUT_CAP_BYTES: usize = 100 * 1024 * 1024; // 100 MB
pub const FILE_HANDLE_MAX_BYTES: usize = 50 * 1024 * 1024; // 50 MB
pub const DEFAULT_IMAGE_MAX_PIXELS: u64 = 64_000_000;
pub const MAX_SECONDS: u32 = 60;

const MISSING_INPUT_ERR: &str =
    "Connect an image to the File input, or give Data as a Buffer, Uint8Array, or base64 string";

fn env_image_max_pixels() -> u64 {
    std::env::var("RUNNER_IMAGE_MAX_PIXELS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_IMAGE_MAX_PIXELS)
}

fn parse_byte_array(arr: &[Value]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let b = item.as_u64().filter(|&n| n <= 255)?;
        out.push(b as u8);
    }
    Some(out)
}

fn to_buffer(data: &Value) -> Result<Vec<u8>, String> {
    match data {
        Value::String(s) => Ok(crate::connectors::helpers::decode_base64_forgiving(s)),
        Value::Array(arr) => parse_byte_array(arr).ok_or_else(|| MISSING_INPUT_ERR.to_string()),
        Value::Object(m) => {
            if m.get("type").and_then(Value::as_str) == Some("Buffer") {
                if let Some(arr) = m.get("data").and_then(Value::as_array) {
                    if let Some(bytes) = parse_byte_array(arr) {
                        return Ok(bytes);
                    }
                }
            }
            if let Some(inner) = m.get("data") {
                match inner {
                    Value::Array(arr) => {
                        if let Some(bytes) = parse_byte_array(arr) {
                            return Ok(bytes);
                        }
                    }
                    Value::Object(im) if im.get("type").and_then(Value::as_str) == Some("Buffer") => {
                        if let Some(arr) = im.get("data").and_then(Value::as_array) {
                            if let Some(bytes) = parse_byte_array(arr) {
                                return Ok(bytes);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Err(MISSING_INPUT_ERR.to_string())
        }
        _ => Err(MISSING_INPUT_ERR.to_string()),
    }
}

fn parse_opt_int(map: &serde_json::Map<String, Value>, key: &str, min: i64, max: i64) -> Result<Option<u32>, String> {
    let Some(v) = map.get(key) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let n = v
        .as_i64()
        .or_else(|| {
            v.as_f64().and_then(|f| {
                if f.is_finite() && f.fract() == 0.0 {
                    Some(f as i64)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| format!("{key}: Expected integer"))?;
    if n < min {
        return Err(format!("{key}: Number must be greater than or equal to {min}"));
    }
    if n > max {
        return Err(format!("{key}: Number must be less than or equal to {max}"));
    }
    Ok(Some(n as u32))
}

fn strip_extension(filename: &str) -> &str {
    match filename.rfind('.') {
        Some(pos) => &filename[..pos],
        None => filename,
    }
}

fn output_extension(format: &str) -> &'static str {
    match format {
        "jpeg" => "jpg",
        "png" => "png",
        "webp" => "webp",
        "avif" => "avif",
        _ => "jpg",
    }
}

pub async fn run_image_resize(
    inputs: &Value,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<Value, String> {
    run_image_resize_with_options(inputs, env_image_max_pixels(), MAX_SECONDS, cancel_rx).await
}

pub async fn run_image_resize_with_options(
    inputs: &Value,
    max_pixels: u64,
    timeout_seconds: u32,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<Value, String> {
    let map = inputs
        .as_object()
        .ok_or_else(|| "Image Resize inputs must be an object".to_string())?;

    let width = parse_opt_int(map, "width", 1, 10_000)?;
    let height = parse_opt_int(map, "height", 1, 10_000)?;

    let format = match map.get("format") {
        None | Some(Value::Null) => "jpeg",
        Some(v) => match v.as_str() {
            Some(s @ ("jpeg" | "png" | "webp" | "avif")) => s,
            _ => return Err("format: Invalid enum value. Expected 'jpeg' | 'png' | 'webp' | 'avif'".to_string()),
        },
    };

    let fit = match map.get("fit") {
        None | Some(Value::Null) => "cover",
        Some(v) => match v.as_str() {
            Some(s @ ("cover" | "contain" | "fill" | "inside" | "outside")) => s,
            _ => return Err("fit: Invalid enum value. Expected 'cover' | 'contain' | 'fill' | 'inside' | 'outside'".to_string()),
        },
    };

    let quality = parse_opt_int(map, "quality", 1, 100)?.unwrap_or(80);

    if width.is_none() && height.is_none() {
        return Err("At least one of width or height must be provided".to_string());
    }

    let (bytes, input_filename) = match map.get("file") {
        Some(v) if !v.is_null() => {
            let fh = decode_file_handle(v)?;
            (fh.bytes, Some(fh.filename))
        }
        _ => match map.get("data") {
            Some(v) if !v.is_null() => (to_buffer(v)?, None),
            _ => return Err(MISSING_INPUT_ERR.to_string()),
        },
    };

    if bytes.len() > HARD_INPUT_CAP_BYTES {
        return Err(format!(
            "Input exceeds {} MB cap",
            HARD_INPUT_CAP_BYTES / (1024 * 1024)
        ));
    }

    let res = run_helper_image_resize(
        &bytes,
        &ImageResizeParams {
            width,
            height,
            format: format.to_string(),
            fit: fit.to_string(),
            quality,
            max_pixels,
            timeout_seconds,
        },
        FILE_HANDLE_MAX_BYTES,
        cancel_rx,
    )
    .await?;

    if res.bytes.len() > FILE_HANDLE_MAX_BYTES {
        return Err(format!(
            "The result exceeds {} MB. Choose a smaller size, or another format.",
            FILE_HANDLE_MAX_BYTES / (1024 * 1024)
        ));
    }

    let base_name = input_filename
        .as_deref()
        .map(strip_extension)
        .filter(|s| !s.is_empty())
        .unwrap_or("image");
    let out_filename = format!("{base_name}.{}", output_extension(format));
    let mime_type = format!("image/{format}");
    let byte_length = res.bytes.len();
    let file_val = encode_file_handle(&res.bytes, &out_filename, &mime_type);

    Ok(json!({
        "file": file_val,
        "width": res.width,
        "height": res.height,
        "format": res.format,
        "byteLength": byte_length,
    }))
}
