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


#[tokio::test(flavor="multi_thread",worker_threads=2)] async fn mgr_pdf(){
 // environment of the child
 unsafe{std::env::set_var("KF_MGR_FAKE_SECRET","visible")};
 let big=vec!["x".repeat(50).as_str().to_string();1]; let _=big;
 let pdf=build_minimal_pdf(&["Hello"]);
 let sh=std::env::temp_dir().join("kfmgr-env.sh"); let out=std::env::temp_dir().join("kfmgr-env.txt"); let _=std::fs::remove_file(&out);
 std::fs::write(&sh,format!("#!/bin/sh\nenv > {}\nexit 3\n",out.display())).unwrap();
 use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&sh,std::fs::Permissions::from_mode(0o755)).unwrap();
 unsafe{std::env::set_var("KF_NATIVE_HELPER_BIN",&sh)};
 let r=kf_engine::native_helper::run_document_extract("pdf_extract",pdf.clone(),1<<20,None).await; println!("ENV run={r:?}");
 unsafe{std::env::remove_var("KF_NATIVE_HELPER_BIN")};
 println!("ENV child sees secret: {}",std::fs::read_to_string(&out).unwrap_or_default().contains("KF_MGR_FAKE_SECRET")); let _=std::fs::remove_file(&out); let _=std::fs::remove_file(&sh);
 for (n,pages) in [("two",vec!["Hello world","Second page"]),("three",vec!["a","","c"]),("paren",vec!["(x) \\ y"]),("spaces",vec!["a  b   c "])] {
  let p=build_minimal_pdf(&pages); let node=run_node_pdf_extract(&p); let ru=kf_engine::native_helper::run_document_extract("pdf_extract",p.clone(),1<<20,None).await; println!("PDF {n}\n  node={node}\n  rust={ru:?}"); }
 let many:Vec<String>=(0..300).map(|i|format!("Page {i} text")).collect(); let refs:Vec<&str>=many.iter().map(|s|s.as_str()).collect(); let p=build_minimal_pdf(&refs);
 let node=run_node_pdf_extract(&p).to_string(); let ru=kf_engine::native_helper::run_document_extract("pdf_extract",p.clone(),1<<20,None).await.unwrap(); println!("PDF 300 pages node_len={} rust_len={} rust={:?}",node.len(),ru.len(),&ru[..60]);
 let r=kf_engine::native_helper::run_document_extract("pdf_extract",p.clone(),1000,None).await; println!("PDF cap={r:?}");
 if let Ok(l)=std::env::var("MGR_PDFS"){ for f in l.split(':').filter(|x|!x.is_empty()){ let b=std::fs::read(f).unwrap(); let node=run_node_pdf_extract(&b); let nt=node["out"]["text"].as_str().or(node["text"].as_str()).or(node["output"]["text"].as_str()).unwrap_or("").to_string(); let t=std::time::Instant::now(); let ru=kf_engine::native_helper::run_document_extract("pdf_extract",b.clone(),50<<20,None).await; let rt=ru.clone().unwrap_or_default(); let w=|s:&str|s.split_whitespace().map(String::from).collect::<Vec<_>>(); println!("REAL size={} equal={} words_equal={} N={:?} R={:?} node_chars={} rust_chars={} err={:?} ms={}",b.len(),nt==rt,w(&nt)==w(&rt),nt.chars().take(90).collect::<String>(),rt.chars().take(90).collect::<String>(),nt.chars().count(),rt.chars().count(),ru.err(),t.elapsed().as_millis()); } }
}
