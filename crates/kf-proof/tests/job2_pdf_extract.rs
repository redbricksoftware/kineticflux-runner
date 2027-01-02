use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use kf_engine::components::core_steps::run_text_extract;
use kf_engine::components::r2a_steps::encode_file_handle;
use kf_engine::native_helper::{run_native_helper, NativeHelperRequest};
use serde_json::{json, Value};
use tokio::sync::watch;

/// Build a valid PDF 1.4 document with one or more pages containing Helvetica text streams.
/// Passing an empty `pages` slice or empty string produces a valid PDF with no readable text.
fn build_minimal_pdf(pages: &[&str]) -> Vec<u8> {
    let mut pdf = Vec::new();
    let mut offsets = vec![0usize]; // obj 0 unused

    let push_obj = |pdf: &mut Vec<u8>, offsets: &mut Vec<usize>, id: usize, body: &str| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{id} 0 obj\n{body}\nendobj\n").as_bytes());
    };

    pdf.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");

    let num_pages = pages.len().max(1);
    let kids: Vec<String> = (0..num_pages).map(|i| format!("{} 0 R", 4 + i * 2)).collect();
    // 1: Catalog, 2: Pages, 3: Font
    push_obj(&mut pdf, &mut offsets, 1, "<< /Type /Catalog /Pages 2 0 R >>");
    push_obj(
        &mut pdf,
        &mut offsets,
        2,
        &format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), num_pages),
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        3,
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );

    for (i, text) in pages.iter().enumerate() {
        let page_id = 4 + i * 2;
        let content_id = page_id + 1;
        let escaped = text.replace('\\', "\\\\").replace('(', "\\(").replace(')', "\\)");
        let stream = if text.is_empty() {
            String::new()
        } else {
            format!("BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET")
        };
        push_obj(
            &mut pdf,
            &mut offsets,
            page_id,
            &format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            ),
        );
        push_obj(
            &mut pdf,
            &mut offsets,
            content_id,
            &format!("<< /Length {} >>\nstream\n{stream}\nendstream", stream.len()),
        );
    }

    let xref_offset = pdf.len();
    let total_objs = offsets.len();
    pdf.extend_from_slice(format!("xref\n0 {total_objs}\n").as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets[1..] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {total_objs} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
        )
        .as_bytes(),
    );
    pdf
}

/// Build a minimal encrypted PDF header (standard security handler `/Encrypt`).
fn build_encrypted_pdf() -> Vec<u8> {
    let mut pdf = Vec::new();
    let mut offsets = vec![0usize];
    let push_obj = |pdf: &mut Vec<u8>, offsets: &mut Vec<usize>, id: usize, body: &str| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{id} 0 obj\n{body}\nendobj\n").as_bytes());
    };
    pdf.extend_from_slice(b"%PDF-1.4\n");
    push_obj(&mut pdf, &mut offsets, 1, "<< /Type /Catalog /Pages 2 0 R >>");
    push_obj(&mut pdf, &mut offsets, 2, "<< /Type /Pages /Kids [] /Count 0 >>");
    push_obj(
        &mut pdf,
        &mut offsets,
        3,
        "<< /Filter /Standard /V 2 /R 3 /Length 128 /O <0000000000000000000000000000000000000000000000000000000000000000> /U <0000000000000000000000000000000000000000000000000000000000000000> /P -3904 >>",
    );
    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
    for off in &offsets[1..] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Encrypt 3 0 R /ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>] >>\nstartxref\n{xref_offset}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    pdf
}

fn run_node_pdf_extract(pdf_bytes: &[u8]) -> Value {
    let script = r#"
const { TextExtractComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/text-extract/text-extract.component.js');
const { disposeExtractProcesses } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/text-extract/extractHost.js');
let raw = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) raw += chunk;
const buf = Buffer.from(raw, 'base64');
const warnings = [];
const comp = new TextExtractComponent();
try {
  const out = await comp.build({
    inputs: { data: buf, format: 'auto' },
    signal: new AbortController().signal,
    organizationId: 'org-test',
    emit: (e) => { if (e.level === 'warn') warnings.push(e.message); },
  });
  process.stdout.write(JSON.stringify({ ok: true, out, warnings }));
} catch (err) {
  process.stdout.write(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
} finally {
  await disposeExtractProcesses();
}
"#;
    let mut child = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node pdf extract");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(B64_STD.encode(pdf_bytes).as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "node pdf extract failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
async fn pdf_extract_matches_node_on_text_multipage_empty_encrypted_and_malformed() {
    // 1. Single-page PDF via data (base64)
    let single = build_minimal_pdf(&["Hello KineticFlux PDF"]);
    let out = run_text_extract(
        &json!({
            "data": { "encoding": "base64", "data": B64_STD.encode(&single) },
            "format": "auto"
        }),
        None,
    )
    .await
    .expect("single-page PDF extraction failed");
    assert_eq!(out.format, "pdf");
    assert_eq!(out.text, "Hello KineticFlux PDF\n\n");
    assert!(out.warnings.is_empty());

    let node_single = run_node_pdf_extract(&single);
    assert_eq!(node_single["ok"], true, "node failed: {node_single}");
    assert_eq!(out.text, node_single["out"]["text"].as_str().unwrap());

    // 2. Multi-page PDF via FileHandle (`file` input) — exact equality with Node
    let multi = build_minimal_pdf(&["Page One Text", "Page Two Text"]);
    let fh = encode_file_handle(&multi, "report.pdf", "application/pdf");
    let out_multi = run_text_extract(&json!({ "file": fh, "format": "auto" }), None)
        .await
        .expect("multi-page FileHandle PDF failed");
    assert_eq!(out_multi.format, "pdf");
    let node_multi = run_node_pdf_extract(&multi);
    assert_eq!(node_multi["ok"], true, "node multi failed: {node_multi}");
    assert_eq!(out_multi.text, node_multi["out"]["text"].as_str().unwrap());

    // 2b. Page with empty middle page — exact equality with Node
    let three = build_minimal_pdf(&["a", "", "c"]);
    let out_three = run_text_extract(
        &json!({ "data": { "encoding": "base64", "data": B64_STD.encode(&three) }, "format": "pdf" }),
        None,
    )
    .await
    .expect("three-page PDF failed");
    let node_three = run_node_pdf_extract(&three);
    assert_eq!(node_three["ok"], true);
    assert_eq!(out_three.text, node_three["out"]["text"].as_str().unwrap());

    // 3. Empty/no-text PDF emits exact v3 warning
    let empty = build_minimal_pdf(&[""]);
    let out_empty = run_text_extract(
        &json!({
            "data": { "encoding": "base64", "data": B64_STD.encode(&empty) },
            "format": "pdf"
        }),
        None,
    )
    .await
    .expect("empty PDF failed");
    assert_eq!(out_empty.text.trim(), "");
    assert_eq!(
        out_empty.warnings,
        vec![
            "text-extract: the PDF contains no text that can be read. It may be a scan, or its fonts do not say which characters they show."
        ]
    );

    // 4. Encrypted PDF returns exact Node error text
    let enc = build_encrypted_pdf();
    let enc_err = run_text_extract(
        &json!({
            "data": { "encoding": "base64", "data": B64_STD.encode(&enc) },
            "format": "pdf"
        }),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(enc_err, "The PDF is encrypted and needs a password");

    // 5. Malformed PDF fails cleanly without crashing worker
    let bad_err = run_text_extract(
        &json!({ "data": "%PDF-1.7\nnot valid pdf data", "format": "auto" }),
        None,
    )
    .await
    .unwrap_err();
    assert!(bad_err.contains("PDF extraction failed"), "got: {bad_err}");

    let _ = HashMap::<String, String>::new();
}

#[tokio::test]
async fn native_helper_kills_child_on_timeout_and_cancel() {
    // Use `/bin/sleep` (via a tiny wrapper script in temp dir that prints its PID)
    // as a stand-in helper to prove timeout and cancel terminate the child process promptly.
    let dir = std::env::temp_dir().join(format!("kf-helper-test-{}", std::process::id()));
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

    // SAFETY: single-threaded test invocation (`--test-threads=1`).
    unsafe {
        std::env::set_var("KF_NATIVE_HELPER_BIN", &script_path);
    }

    // Timeout case
    let start = std::time::Instant::now();
    let err = run_native_helper(NativeHelperRequest {
        op: "sleep_timeout".to_string(),
        params: json!({}),
        payload: Vec::new(),
        timeout: Duration::from_millis(250),
        max_output_bytes: 1024,
        max_rss_bytes: 0,
        cancel_rx: None,
    })
    .await
    .unwrap_err();
    assert!(err.timed_out, "expected timeout error, got: {err:?}");
    assert!(start.elapsed() < Duration::from_secs(3));

    if let Ok(pid_txt) = std::fs::read_to_string(&pid_file) {
        if let Ok(pid) = pid_txt.trim().parse::<i32>() {
            let alive = Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .is_ok_and(|s| s.success());
            assert!(!alive, "timed-out helper child PID {pid} must be dead");
        }
    }

    // Cancel case
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        run_native_helper(NativeHelperRequest {
            op: "sleep_cancel".to_string(),
            params: json!({}),
            payload: Vec::new(),
            timeout: Duration::from_secs(30),
            max_output_bytes: 1024,
            max_rss_bytes: 0,
            cancel_rx: Some(rx),
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    tx.send(true).unwrap();
    let cerr = task.await.unwrap().unwrap_err();
    assert!(cerr.cancelled, "expected cancel error, got: {cerr:?}");

    unsafe {
        std::env::remove_var("KF_NATIVE_HELPER_BIN");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn native_helper_strips_parent_env_and_drains_large_stderr() {
    let dir = std::env::temp_dir().join(format!("kf-helper-env-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let env_file = dir.join("child.env");
    let script_path = dir.join("env-helper.sh");
    // Dump child env, write 256 KiB to stderr (4x OS pipe buffer), then emit a valid frame.
    let script = format!(
        "#!/bin/sh\n/usr/bin/env > '{}'\n/usr/bin/head -c 262144 /dev/zero | /usr/bin/tr '\\0' 'e' >&2\n/usr/bin/python3 -c 'import json,struct,sys; h=json.dumps({{\"ok\":True,\"meta\":{{\"width\":1,\"height\":1,\"format\":\"png\"}}}}).encode(); p=b\"ok\"; sys.stdout.buffer.write(struct.pack(\">I\",len(h))+h+struct.pack(\">I\",len(p))+p); sys.stdout.buffer.flush()'\n",
        env_file.display()
    );
    std::fs::write(&script_path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    unsafe {
        std::env::set_var("KF_MGR_FAKE_SECRET", "super-secret-value-123");
        std::env::set_var("KF_NATIVE_HELPER_BIN", &script_path);
    }

    for op in ["pdf_extract", "image_resize"] {
        let _ = std::fs::remove_file(&env_file);
        let start = std::time::Instant::now();
        let resp = run_native_helper(NativeHelperRequest {
            op: op.to_string(),
            params: json!({}),
            payload: Vec::new(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 1024,
            max_rss_bytes: 0,
            cancel_rx: None,
        })
        .await
        .unwrap_or_else(|e| panic!("{op} failed: {e}"));
        assert_eq!(resp.payload, b"ok");
        assert!(start.elapsed() < Duration::from_secs(3), "{op} stalled on stderr");
        let child_env = std::fs::read_to_string(&env_file).unwrap();
        assert!(
            !child_env.contains("KF_MGR_FAKE_SECRET") && !child_env.contains("super-secret-value-123"),
            "{op} leaked secret env var into child:\n{child_env}"
        );
        if op == "image_resize" {
            assert!(
                !child_env.contains("KF_PDFIUM_LIB_PATH"),
                "image_resize must not receive KF_PDFIUM_LIB_PATH:\n{child_env}"
            );
        }
    }

    unsafe {
        std::env::remove_var("KF_NATIVE_HELPER_BIN");
        std::env::remove_var("KF_MGR_FAKE_SECRET");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
