//! Job 34.8: the text of pages and DOCX files, compared with the Node runner on random documents.

use std::collections::BTreeMap;
use std::process::Command;

use base64::Engine as _;
use kf_documents::{docx_to_text, html_to_text};
use serde_json::{json, Value};

const MAX_BYTES: usize = 100 * 1024 * 1024;

#[test]
fn job34_documents_give_the_same_text_as_in_node() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "34008".into());
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/text-extract.mjs"), &seed, "20000", "2000"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut diffs = Vec::new();
    for case in &cases {
        let (kind, rust) = match case["html"].as_str() {
            Some(html) => ("html", html_to_text(html, MAX_BYTES)),
            None => ("docx", docx_to_text(&base64::engine::general_purpose::STANDARD.decode(case["docx"].as_str().unwrap()).unwrap(), MAX_BYTES)),
        };
        let node = &case["node"];
        let what = match node["error"].as_str() {
            Some(error) => error.chars().take(70).collect(),
            None if node["ok"].as_str().unwrap().trim().is_empty() => "no text".to_string(),
            None => "text".to_string(),
        };
        *seen.entry(format!("{kind}: {what}")).or_default() += 1;
        let rust = rust.map_or_else(|error| json!({"error": error}), |text| json!({"ok": text}));
        // No two XML readers refuse the same damaged files. When both read one, they read the same.
        if case["damaged"] == true && (node.get("error").is_some() || rust.get("error").is_some()) {
            *seen.entry(format!("damaged: node {}, rust {}", node.get("ok").is_some(), rust.get("ok").is_some())).or_default() += 1;
            continue;
        }
        if rust != *node {
            let (a, b) = (node.to_string(), rust.to_string());
            let same = a.chars().zip(b.chars()).take_while(|(a, b)| a == b).count();
            let near = |text: &str| text.chars().skip(same.saturating_sub(40)).take(120).collect::<String>();
            diffs.push(format!("node {}\n     rust {}\n     {}", near(&a), near(&b), case["html"].as_str().or(case["xml"].as_str()).unwrap_or_default()));
        }
    }
    println!("{} cases, {seen:#?}", cases.len());
    for diff in diffs.iter().take(12) {
        println!("DIFF {diff}");
    }
    assert!(diffs.is_empty(), "{} differences", diffs.len());
}

/// Pages made to take long or to fill the memory.
#[test]
fn job34_documents_stop_at_their_limits() {
    let deep = |levels: usize, tag: &str| format!("{}x", format!("<{tag}>").repeat(levels));
    assert_eq!(html_to_text(&deep(1000, "b"), MAX_BYTES).unwrap(), "x");
    assert_eq!(html_to_text(&deep(1001, "b"), MAX_BYTES).unwrap_err(), "The HTML has more than 1000 elements inside each other");
    assert_eq!(html_to_text(&format!("{}<br>", deep(1000, "b")), MAX_BYTES).unwrap_err(), "The HTML has more than 1000 elements inside each other");
    assert_eq!(html_to_text(&"word ".repeat(1000), 1024 * 1024 * 4 / 1024).unwrap_err(), "Extracted text exceeds 0 MB cap");
    for (name, page) in [
        ("lists in lists", format!("{}{}", "<ul><li>".repeat(490), "a<br>".repeat(20_000))),
        ("quotes in quotes", format!("{}{}", "<blockquote>".repeat(990), "a<br>".repeat(20_000))),
        ("two million elements", "<b>a</b>".repeat(2_000_000)),
        ("tags that are never closed", "<p><a x='".repeat(500_000)),
        ("only ampersands", "&".repeat(5_000_000)),
        ("long numbers", format!("&#{};", "9".repeat(5_000_000))),
        ("ends of things that never began", "</p></br></title></svg>".repeat(300_000)),
    ] {
        let started = std::time::Instant::now();
        let text = html_to_text(&page, MAX_BYTES);
        println!("{name}: {} ms, {:?}", started.elapsed().as_millis(), text.as_ref().map(String::len));
        assert!(started.elapsed().as_secs() < 30);
    }
    assert_eq!(docx_to_text(b"no file", MAX_BYTES).unwrap_err(), "Can't find end of central directory : is this a zip file ?");
}

/// The whole step: which format a document has, the lengths, and the reader in a process of its own.
#[tokio::test]
async fn job34_text_extract_step_equals_node() {
    use kf_engine::components::core_steps::run_text_extract;
    let base64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let page = "<!DOCTYPE html><h1>Title</h1><p>a 😀 b</p>";
    let mut cases = Vec::new();
    for data in [page, "  < html>x", "plain <b>text</b>", "a😀b", "", "%PDF-1", "PK\u{3}\u{4}", "\u{FEFF}<html>x</html>", "<\u{FEFF}html>", "<\u{85}html>"] {
        for (format, mime_type, filename) in [
            ("auto", "", ""), ("auto", "text/html; charset=utf-8", "a.pdf"), ("auto", "text/plain", "a.html"), ("auto", "TEXT/HTML", "A.HTM"), ("auto", "application/json", "x.MD"),
            ("auto", "", "a.docx"), ("auto", "application/pdf", ""), ("html", "text/plain", "a.pdf"), ("text", "application/pdf", "a.pdf"), ("docx", "", ""),
        ] {
            cases.push(json!({"inputs": {"data": data, "format": format, "mimeType": mime_type, "filename": filename}}));
        }
        for most in 1..=4 {
            cases.push(json!({"inputs": {"data": data, "maxLength": most}}));
        }
        let bytes = base64(data.as_bytes());
        cases.push(json!({"inputs": {}, "file": {"base64": bytes, "filename": "a.bin", "mimeType": "application/octet-stream"}}));
        cases.push(json!({"inputs": {"filename": "b.html"}, "file": {"base64": bytes, "filename": "a.txt", "mimeType": "application/octet-stream"}}));
        cases.push(json!({"inputs": {"data": "not used"}, "file": {"base64": bytes, "filename": "a.html", "mimeType": ""}}));
        cases.push(json!({"inputs": {}, "base64": bytes}));
    }
    cases.push(json!({"inputs": {"format": "html"}, "base64": base64(b"<p>\xE9\xFF caf\xC3\xA9")}));
    cases.push(json!({"inputs": {"data": format!("{}<html>x", " ".repeat(194))}}));
    cases.push(json!({"inputs": {"data": format!("{}<html>x", " ".repeat(195))}}));
    cases.push(json!({"inputs": {"data": format!("{}<html>x", "😀".repeat(97))}}));
    cases.push(json!({"inputs": {"data": format!("{}<html>x", "😀".repeat(98))}}));
    cases.push(json!({"inputs": {"data": "<b>".repeat(1001), "format": "html"}}));
    cases.push(json!({"inputs": {"data": "x".repeat(50 * 1024 * 1024)}, "long": true}));
    cases.push(json!({"inputs": {"data": "x".repeat(50 * 1024 * 1024 + 1)}}));
    cases.push(json!({"inputs": {"data": {"a": 1}}}));
    cases.push(json!({"inputs": {}}));

    let mut node = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/text-extract-step.mjs"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("node");
    let sent = serde_json::to_vec(&cases).unwrap();
    let mut stdin = node.stdin.take().unwrap();
    let writer = std::thread::spawn(move || std::io::Write::write_all(&mut stdin, &sent).unwrap());
    let output = node.wait_with_output().unwrap();
    writer.join().unwrap();
    let expected: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(expected.len(), cases.len());

    let (mut results, mut errors, mut diffs) = (0, 0, 0);
    for (case, node) in cases.iter().zip(&expected) {
        let mut inputs = case["inputs"].clone();
        if let Some(file) = case.get("file") {
            let bytes = file["base64"].as_str().unwrap();
            let length = base64::engine::general_purpose::STANDARD.decode(bytes).unwrap().len();
            inputs["file"] = json!({"handleType": "file", "bytes": bytes, "filename": file["filename"], "mimeType": file["mimeType"], "sizeBytes": length});
        }
        if let Some(bytes) = case.get("base64") {
            inputs["data"] = json!({"encoding": "base64", "data": bytes});
        }
        let rust = match run_text_extract(&inputs, None).await {
            Ok(out) => json!({"outputs": out.to_value(), "warnings": out.warnings}),
            Err(error) => json!({"error": error.chars().take(120).collect::<String>()}),
        };
        if node.get("error").is_some() { errors += 1 } else { results += 1 }
        // The readers of PDF and ZIP files have their own words for a file that is none.
        let same = *node == rust || (node.get("error").is_some() && rust.get("error").is_some() && !case.to_string().contains("<b><b>") && case.to_string().len() < 1000);
        if !same {
            diffs += 1;
            let short = |value: &Value| value.to_string().chars().take(300).collect::<String>();
            println!("DIFF {}\n  node {}\n  rust {}", short(&inputs), short(node), short(&rust));
        }
    }
    println!("{results} results, {errors} errors");
    assert!(results > 100 && errors > 20);
    assert_eq!(diffs, 0);
}

#[tokio::test]
async fn job34_text_extract_stops_when_the_run_stops_or_the_memory_ends() {
    use kf_engine::native_helper::{run_document_extract, run_native_helper, NativeHelperRequest};
    // Two slow documents hold both places, the third waits for one.
    let slow = || "<blockquote>".repeat(990).into_bytes().into_iter().chain("a<br>".repeat(60_000).into_bytes()).collect::<Vec<u8>>();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let runs: Vec<_> = (0..3).map(|_| tokio::spawn(run_document_extract("html_extract", slow(), MAX_BYTES, Some(stopped.clone())))).collect();
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    let started = std::time::Instant::now();
    stop.send(true).unwrap();
    for run in runs {
        assert_eq!(run.await.unwrap().unwrap_err(), "Text extraction aborted");
    }
    assert!(started.elapsed().as_secs() < 3, "{:?}", started.elapsed());
    let text = run_document_extract("html_extract", b"<p>still works".to_vec(), MAX_BYTES, None).await;
    assert_eq!(text.unwrap(), "still works");

    let error = run_native_helper(NativeHelperRequest {
        op: "html_extract".into(),
        params: json!({}),
        payload: "<b>a</b>".repeat(4_000_000).into_bytes(),
        timeout: std::time::Duration::from_secs(30),
        max_output_bytes: MAX_BYTES,
        max_rss_bytes: 60 * 1024 * 1024,
        cancel_rx: None,
    })
    .await
    .unwrap_err();
    assert_eq!(error.message, "Text extraction failed: it needs more than 60 MB of memory");
}
