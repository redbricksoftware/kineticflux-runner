use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use kf_engine::components::image_resize::{run_image_resize, run_image_resize_with_options};
use kf_engine::components::r2a_steps::encode_file_handle;
use kf_engine::engine::{
    execute_run, expected_component_version, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode,
};
use kf_engine::native_helper::{run_native_helper, NativeHelperRequest};
use serde_json::{json, Value};
use tokio::sync::watch;

fn load_recording_cases() -> Vec<Value> {
    let doc: Value = serde_json::from_str(include_str!("../recordings/core/core.image-resize.json")).expect("parse recording json");
    doc["cases"].as_array().expect("cases array").clone()
}

fn run_node_batch(requests: &[Value], max_pixels: Option<u64>) -> Vec<Value> {
    let script = r#"
const { ImageResizeComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/image-resize/image-resize.component.js');
let raw = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) raw += chunk;
const reqs = JSON.parse(raw);
const comp = new ImageResizeComponent();
const results = [];
for (const req of reqs) {
  const inputs = { ...req };
  if (inputs.file && typeof inputs.file.bytes === 'string') {
    inputs.file = { ...inputs.file, bytes: Buffer.from(inputs.file.bytes, 'base64') };
  }
  try {
    const out = await comp.build({
      inputs,
      signal: new AbortController().signal,
      organizationId: 'org-test',
      emit: () => {},
    });
    results.push({
      ok: true,
      out: {
        ...out,
        file: {
          ...out.file,
          bytes: out.file.bytes.toString('base64'),
        },
      },
    });
  } catch (err) {
    results.push({
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}
process.stdout.write(JSON.stringify(results));
"#;
    let mut cmd = Command::new("node");
    cmd.arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(mp) = max_pixels {
        cmd.env("RUNNER_IMAGE_MAX_PIXELS", mp.to_string());
    }
    let mut child = cmd.spawn().expect("spawn node image-resize batch");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&serde_json::to_vec(requests).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "node image-resize batch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn generate_node_fixtures() -> Value {
    let script = r#"
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const sharp = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/sharp');

// 1. Asymmetric RGB PNG (24x16) with distinct quadrant colors so crop/rotate/flip errors jump out.
const rgbW = 24, rgbH = 16;
const rgbRaw = Buffer.alloc(rgbW * rgbH * 3);
for (let y = 0; y < rgbH; y++) {
  for (let x = 0; x < rgbW; x++) {
    const i = (y * rgbW + x) * 3;
    rgbRaw[i] = Math.round((x / (rgbW - 1)) * 255);
    rgbRaw[i + 1] = Math.round((y / (rgbH - 1)) * 255);
    rgbRaw[i + 2] = (x < rgbW / 2 ? 40 : 200);
  }
}
const rgbPng = await sharp(rgbRaw, { raw: { width: rgbW, height: rgbH, channels: 3 } }).png().toBuffer();

// 2. Transparent RGBA PNG (20x12) with gradient alpha.
const rgbaW = 20, rgbaH = 12;
const rgbaRaw = Buffer.alloc(rgbaW * rgbaH * 4);
for (let y = 0; y < rgbaH; y++) {
  for (let x = 0; x < rgbaW; x++) {
    const i = (y * rgbaW + x) * 4;
    rgbaRaw[i] = x < 10 ? 220 : 30;
    rgbaRaw[i + 1] = y < 6 ? 180 : 60;
    rgbaRaw[i + 2] = 140;
    rgbaRaw[i + 3] = Math.round((x / (rgbaW - 1)) * 255);
  }
}
const rgbaPng = await sharp(rgbaRaw, { raw: { width: rgbaW, height: rgbaH, channels: 4 } }).png().toBuffer();

// 3. EXIF-oriented JPEGs (24x16) for orientations 2..8.
const exifJpegs = {};
for (const orient of [2, 3, 4, 5, 6, 7, 8]) {
  exifJpegs[String(orient)] = (
    await sharp(rgbRaw, { raw: { width: rgbW, height: rgbH, channels: 3 } })
      .jpeg({ quality: 92 })
      .withMetadata({ orientation: orient })
      .toBuffer()
  ).toString('base64');
}

// 4. Multi-frame animated GIF (2 frames, 16x10).
const frame1 = Buffer.alloc(16 * 10 * 3, 0);
const frame2 = Buffer.alloc(16 * 10 * 3, 0);
for (let i = 0; i < 16 * 10; i++) {
  frame1[i * 3] = 240; frame1[i * 3 + 1] = 40; frame1[i * 3 + 2] = 40;
  frame2[i * 3] = 40; frame2[i * 3 + 1] = 200; frame2[i * 3 + 2] = 40;
}
const animatedGif = await sharp(Buffer.concat([frame1, frame2]), {
  raw: { width: 16, height: 20, channels: 3, pageHeight: 10 },
}).gif({ delay: [100, 100], loop: 0 }).toBuffer();

// 5. Large-dimension JPEG (100x80) to test shrink-on-load parity.
const bigW = 100, bigH = 80;
const bigRaw = Buffer.alloc(bigW * bigH * 3);
for (let y = 0; y < bigH; y++) {
  for (let x = 0; x < bigW; x++) {
    const i = (y * bigW + x) * 3;
    bigRaw[i] = (x * 7 + y * 3) % 256;
    bigRaw[i + 1] = (x * 2 + y * 11) % 256;
    bigRaw[i + 2] = (x * 5 + y * 5) % 256;
  }
}
const bigJpeg = await sharp(bigRaw, { raw: { width: bigW, height: bigH, channels: 3 } })
  .jpeg({ quality: 90 })
  .toBuffer();

// 6. WebP input (80x60) to test WebP scale-on-load parity.
const bigWebp = await sharp(bigRaw, { raw: { width: bigW, height: bigH, channels: 3 } })
  .resize(80, 60)
  .webp({ quality: 85 })
  .toBuffer();

// 7. Truncated PNG.
const truncatedPng = rgbPng.subarray(0, Math.floor(rgbPng.length / 2));

process.stdout.write(JSON.stringify({
  rgbPng: rgbPng.toString('base64'),
  rgbaPng: rgbaPng.toString('base64'),
  exifJpegs,
  animatedGif: animatedGif.toString('base64'),
  bigJpeg: bigJpeg.toString('base64'),
  bigWebp: bigWebp.toString('base64'),
  truncatedPng: truncatedPng.toString('base64'),
}));
"#;
    let output = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .output()
        .expect("generate image fixtures");
    assert!(
        output.status.success(),
        "fixture gen failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn assert_output_exact(label: &str, rust_val: &Value, node_val: &Value) {
    assert_eq!(rust_val["width"], node_val["width"], "{label}: width mismatch");
    assert_eq!(rust_val["height"], node_val["height"], "{label}: height mismatch");
    assert_eq!(rust_val["format"], node_val["format"], "{label}: format mismatch");
    assert_eq!(
        rust_val["byteLength"], node_val["byteLength"],
        "{label}: byteLength mismatch (rust={}, node={})",
        rust_val["byteLength"], node_val["byteLength"]
    );
    assert_eq!(
        rust_val["file"]["filename"], node_val["file"]["filename"],
        "{label}: filename mismatch"
    );
    assert_eq!(
        rust_val["file"]["mimeType"], node_val["file"]["mimeType"],
        "{label}: mimeType mismatch"
    );
    assert_eq!(
        rust_val["file"]["sizeBytes"], node_val["file"]["sizeBytes"],
        "{label}: sizeBytes mismatch"
    );
    assert_eq!(
        rust_val["file"]["bytes"], node_val["file"]["bytes"],
        "{label}: output bytes differ from Node sharp"
    );
}

#[tokio::test]
async fn job3_replays_agent2_recordings_byte_for_byte() {
    let cases = load_recording_cases();
    assert!(!cases.is_empty(), "expected recording cases");
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let expected = &case["outcome"];
        let actual = run_image_resize(&inputs, None).await;
        match expected["status"].as_str().unwrap() {
            "ok" => {
                let exp_out: Value =
                    serde_json::from_str(expected["output"].as_str().unwrap()).unwrap();
                let got_out = actual.unwrap_or_else(|e| panic!("{name}: unexpected error: {e}"));
                assert_output_exact(name, &got_out, &exp_out);
            }
            "error" => {
                let exp_msg = expected["error"]["message"].as_str().unwrap();
                let got_msg = actual.unwrap_err();
                assert_eq!(got_msg, exp_msg, "{name}: error message mismatch");
            }
            other => panic!("unexpected status {other} in case {name}"),
        }
    }
}

#[tokio::test]
async fn job3_live_node_parity_all_formats_fits_exif_alpha_gif_caps_and_filenames() {
    let fx = generate_node_fixtures();
    let rgb_png = B64_STD.decode(fx["rgbPng"].as_str().unwrap()).unwrap();
    let rgba_png = B64_STD.decode(fx["rgbaPng"].as_str().unwrap()).unwrap();
    let gif_bytes = B64_STD.decode(fx["animatedGif"].as_str().unwrap()).unwrap();
    let big_jpeg = B64_STD.decode(fx["bigJpeg"].as_str().unwrap()).unwrap();
    let big_webp = B64_STD.decode(fx["bigWebp"].as_str().unwrap()).unwrap();
    let trunc_png = B64_STD.decode(fx["truncatedPng"].as_str().unwrap()).unwrap();

    let rgb_fh = |name: &str| encode_file_handle(&rgb_png, name, "image/png");
    let rgba_fh = |name: &str| encode_file_handle(&rgba_png, name, "image/png");

    let mut cases: Vec<(&str, Value)> = vec![
        // All 4 output formats (including AVIF -> format=="heif", mimeType=="image/avif")
        ("fmt_jpeg_default", json!({ "file": rgb_fh("pic.png"), "width": 12, "height": 8 })),
        ("fmt_jpeg_q50", json!({ "file": rgb_fh("pic.png"), "width": 12, "height": 8, "format": "jpeg", "quality": 50 })),
        ("fmt_jpeg_q95", json!({ "file": rgb_fh("pic.png"), "width": 12, "height": 8, "format": "jpeg", "quality": 95 })),
        ("fmt_png", json!({ "file": rgb_fh("pic.jpg"), "width": 12, "height": 8, "format": "png" })),
        ("fmt_webp", json!({ "file": rgb_fh("pic.png"), "width": 12, "height": 8, "format": "webp", "quality": 75 })),
        ("fmt_avif", json!({ "file": rgb_fh("pic.png"), "width": 12, "height": 8, "format": "avif", "quality": 60 })),
        // All 5 fit modes
        ("fit_cover", json!({ "file": rgb_fh("a.png"), "width": 10, "height": 10, "format": "png", "fit": "cover" })),
        ("fit_contain", json!({ "file": rgb_fh("a.png"), "width": 10, "height": 10, "format": "png", "fit": "contain" })),
        ("fit_fill", json!({ "file": rgb_fh("a.png"), "width": 10, "height": 10, "format": "png", "fit": "fill" })),
        ("fit_inside", json!({ "file": rgb_fh("a.png"), "width": 10, "height": 10, "format": "png", "fit": "inside" })),
        ("fit_outside", json!({ "file": rgb_fh("a.png"), "width": 10, "height": 10, "format": "png", "fit": "outside" })),
        // Single-dimension resize & upscaling
        ("single_width", json!({ "file": rgb_fh("w.png"), "width": 12, "format": "png" })),
        ("single_height", json!({ "file": rgb_fh("h.png"), "height": 8, "format": "png" })),
        ("upscale", json!({ "file": rgb_fh("up.png"), "width": 48, "height": 32, "format": "png" })),
        // Shrink-on-load parity (JPEG & WebP)
        ("jpeg_shrink_8x", json!({ "file": encode_file_handle(&big_jpeg, "big.jpg", "image/jpeg"), "width": 10, "height": 8, "format": "png" })),
        ("jpeg_shrink_4x", json!({ "file": encode_file_handle(&big_jpeg, "big.jpg", "image/jpeg"), "width": 25, "height": 20, "format": "jpeg", "quality": 80 })),
        ("jpeg_shrink_2x", json!({ "file": encode_file_handle(&big_jpeg, "big.jpg", "image/jpeg"), "width": 50, "height": 40, "format": "jpeg", "quality": 80 })),
        ("webp_shrink", json!({ "file": encode_file_handle(&big_webp, "big.webp", "image/webp"), "width": 20, "height": 15, "format": "png" })),
        // Transparent RGBA PNG -> JPEG / PNG / WebP / AVIF (cover & contain)
        ("alpha_to_jpeg_cover", json!({ "file": rgba_fh("t.png"), "width": 10, "height": 8, "format": "jpeg", "fit": "cover" })),
        ("alpha_to_jpeg_contain", json!({ "file": rgba_fh("t.png"), "width": 12, "height": 12, "format": "jpeg", "fit": "contain" })),
        ("alpha_to_png_contain", json!({ "file": rgba_fh("t.png"), "width": 12, "height": 12, "format": "png", "fit": "contain" })),
        ("alpha_to_webp_contain", json!({ "file": rgba_fh("t.png"), "width": 12, "height": 12, "format": "webp", "fit": "contain" })),
        ("alpha_to_avif", json!({ "file": rgba_fh("t.png"), "width": 10, "height": 8, "format": "avif", "quality": 55 })),
        // Animated GIF -> frame 0
        ("gif_to_png", json!({ "file": encode_file_handle(&gif_bytes, "anim.gif", "image/gif"), "width": 8, "height": 5, "format": "png" })),
        ("gif_to_jpeg", json!({ "file": encode_file_handle(&gif_bytes, "anim.gif", "image/gif"), "width": 8, "height": 5, "format": "jpeg" })),
        ("gif_to_webp", json!({ "file": encode_file_handle(&gif_bytes, "anim.gif", "image/gif"), "width": 8, "height": 5, "format": "webp" })),
        // Edge filenames
        ("fname_multi_dot", json!({ "file": rgb_fh("photo.backup.png"), "width": 8, "height": 6, "format": "webp" })),
        ("fname_no_ext", json!({ "file": rgb_fh("avatar"), "width": 8, "height": 6, "format": "png" })),
        ("fname_hidden", json!({ "file": rgb_fh(".hidden"), "width": 8, "height": 6, "format": "jpeg" })),
        ("fname_trailing_dot", json!({ "file": rgb_fh("foo."), "width": 8, "height": 6, "format": "png" })),
        // Error parity
        ("err_no_dims", json!({ "file": rgb_fh("a.png"), "format": "png" })),
        ("err_missing_src", json!({ "width": 8, "height": 6, "format": "png" })),
        ("err_corrupt", json!({ "data": "bm90LWEtdmFsaWQtaW1hZ2U=", "width": 8, "height": 6, "format": "png" })),
        ("err_truncated_png", json!({ "file": encode_file_handle(&trunc_png, "t.png", "image/png"), "width": 8, "height": 6, "format": "png" })),
    ];

    // EXIF orientations 2..8
    for orient in [2, 3, 4, 5, 6, 7, 8] {
        let b64 = fx["exifJpegs"][orient.to_string()].as_str().unwrap();
        let bytes = B64_STD.decode(b64).unwrap();
        cases.push((
            Box::leak(format!("exif_orient_{orient}").into_boxed_str()),
            json!({
                "file": encode_file_handle(&bytes, &format!("o{orient}.jpg"), "image/jpeg"),
                "width": 12,
                "height": 6,
                "format": "png",
                "fit": "cover"
            }),
        ));
    }

    let reqs: Vec<Value> = cases.iter().map(|(_, v)| v.clone()).collect();
    let node_results = run_node_batch(&reqs, None);
    assert_eq!(node_results.len(), cases.len());

    let mut diffs = Vec::new();
    for ((label, inputs), node_res) in cases.iter().zip(node_results.iter()) {
        let rust_res = run_image_resize(inputs, None).await;
        if node_res["ok"] == true {
            match rust_res {
                Ok(out) => {
                    if *label == "fmt_avif" {
                        assert_eq!(out["format"], "heif", "avif must report format=heif");
                        assert_eq!(out["file"]["mimeType"], "image/avif");
                        assert_eq!(out["file"]["filename"], "pic.avif");
                    }
                    let exp = &node_res["out"];
                    if out["file"]["bytes"] != exp["file"]["bytes"]
                        || out["width"] != exp["width"]
                        || out["height"] != exp["height"]
                        || out["format"] != exp["format"]
                        || out["file"]["filename"] != exp["file"]["filename"]
                        || out["file"]["mimeType"] != exp["file"]["mimeType"]
                    {
                        diffs.push(format!(
                            "{label}: rust=({}x{}, fmt={}, bytes={}, fn={}, mime={}) node=({}x{}, fmt={}, bytes={}, fn={}, mime={})",
                            out["width"], out["height"], out["format"], out["byteLength"], out["file"]["filename"], out["file"]["mimeType"],
                            exp["width"], exp["height"], exp["format"], exp["byteLength"], exp["file"]["filename"], exp["file"]["mimeType"]
                        ));
                    }
                }
                Err(e) => diffs.push(format!("{label}: rust ERR={e}, node OK")),
            }
        } else {
            let exp_err = node_res["error"].as_str().unwrap_or("");
            match rust_res {
                Ok(_) => diffs.push(format!("{label}: rust OK, node ERR={exp_err}")),
                Err(e) => {
                    if *label == "err_truncated_png" {
                        // Both must reject truncated PNG cleanly.
                        assert!(!e.is_empty(), "{label}: empty error");
                    } else if e != exp_err {
                        diffs.push(format!("{label}: rust ERR={e:?}, node ERR={exp_err:?}"));
                    }
                }
            }
        }
    }
    assert!(
        diffs.is_empty(),
        "parity diffs ({}/{}):\n{}",
        diffs.len(),
        cases.len(),
        diffs.join("\n")
    );

    // Pixel cap exceeded: both input image cap and resultPixels cap.
    let cap_reqs = vec![
        // Input 24x16=384 > 200
        json!({ "file": rgb_fh("in.png"), "width": 8, "height": 8, "format": "png" }),
        // Input 24x16=384 <= 500, result 40x20=800 > 500
        json!({ "file": rgb_fh("res.png"), "width": 40, "height": 20, "format": "png" }),
    ];
    let cap_node = run_node_batch(&cap_reqs, Some(200));
    let in_cap_err = run_image_resize_with_options(&cap_reqs[0], 200, 60, None)
        .await
        .unwrap_err();
    assert_eq!(in_cap_err, cap_node[0]["error"].as_str().unwrap());

    let cap_node_res = run_node_batch(&cap_reqs[1..], Some(500));
    let res_cap_err = run_image_resize_with_options(&cap_reqs[1], 500, 60, None)
        .await
        .unwrap_err();
    assert_eq!(res_cap_err, cap_node_res[0]["error"].as_str().unwrap());
}

#[tokio::test]
async fn job3_engine_dispatch_and_helper_killability() {
    assert_eq!(expected_component_version("core.image-resize"), Some(2));

    let fx = generate_node_fixtures();
    let rgb_png = B64_STD.decode(fx["rgbPng"].as_str().unwrap()).unwrap();
    let fh = encode_file_handle(&rgb_png, "hero.png", "image/png");

    let snap = RunSnapshot {
        run_id: "job3-run-1".to_string(),
        organization_id: Some("org-1".to_string()),
        nodes: vec![SnapshotNode {
            id: "resize1".to_string(),
            component_id: "core.image-resize".to_string(),
            component_version: json!(2),
            data: json!({
                "file": fh,
                "width": 10,
                "height": 8,
                "format": "webp",
                "fit": "cover",
                "quality": 80,
            }),
        }],
        edges: Vec::<SnapshotEdge>::new(),
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    };
    let res = execute_run(&snap, &HashMap::new(), &EngineOptions::default()).await;
    assert_eq!(res.status, "SUCCEEDED", "run failed: {:?}", res.error);
    let out = res
        .outputs
        .get("resize1")
        .expect("resize1 outputs missing");
    let width: Value = serde_json::from_str(out["width"].as_str()).unwrap();
    let height: Value = serde_json::from_str(out["height"].as_str()).unwrap();
    let format: Value = serde_json::from_str(out["format"].as_str()).unwrap();
    let file: Value = serde_json::from_str(out["file"].as_str()).unwrap();
    let byte_length: Value = serde_json::from_str(out["byteLength"].as_str()).unwrap();
    assert_eq!(width, json!(10));
    assert_eq!(height, json!(8));
    assert_eq!(format, json!("webp"));
    assert_eq!(file["filename"], json!("hero.webp"));
    assert_eq!(file["mimeType"], json!("image/webp"));
    assert_eq!(byte_length, file["sizeBytes"]);

    // Cancel killability through `run_native_helper`
    let (tx, rx) = watch::channel(false);
    tx.send(true).unwrap();
    let cancel_err = run_image_resize(&json!({ "file": fh, "width": 8, "height": 8 }), Some(rx))
        .await
        .unwrap_err();
    assert!(cancel_err.contains("aborted"), "got: {cancel_err}");

    // Timeout kills running child process
    let dir = std::env::temp_dir().join(format!("kf-img-timeout-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pid_file = dir.join("child.pid");
    let script_path = dir.join("sleep-helper.sh");
    std::fs::write(
        &script_path,
        format!("#!/bin/sh\necho $$ > {}\nexec sleep 30\n", pid_file.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    unsafe {
        std::env::set_var("KF_NATIVE_HELPER_BIN", &script_path);
    }
    let err = run_native_helper(NativeHelperRequest {
        op: "image_resize".to_string(),
        params: json!({}),
        payload: Vec::new(),
        timeout: Duration::from_millis(250),
        max_output_bytes: 1024,
        max_rss_bytes: 0,
        cancel_rx: None,
    })
    .await
    .unwrap_err();
    assert!(err.timed_out);
    assert!(
        err.message.contains("Image resize stopped at the time limit"),
        "got: {}",
        err.message
    );
    if let Ok(pid_txt) = std::fs::read_to_string(&pid_file) {
        if let Ok(pid) = pid_txt.trim().parse::<i32>() {
            let alive = Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .is_ok_and(|s| s.success());
            assert!(!alive, "child PID {pid} must be dead after timeout");
        }
    }
    unsafe {
        std::env::remove_var("KF_NATIVE_HELPER_BIN");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
