//! Job 34.2: what a Postgres server may send as text, compared with the parsers of the real Node runner.

use std::collections::BTreeMap;
use std::process::Command;

use kf_engine::components::postgres::decode_pg_text_value;
use serde_json::Value;

#[test]
fn job34_postgres_texts_match_node() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "34002".into());
    let output = Command::new("node")
        .env("TZ", "UTC")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/postgres-values.mjs"), &seed, "6000"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<(u32, String, Option<String>)> = serde_json::from_slice(&output.stdout).unwrap();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut diffs: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for (oid, text, node) in &cases {
        let rust = decode_pg_text_value(*oid, text).ok();
        *seen.entry(match node.as_deref() {
            None => "refused",
            Some("null") => "null",
            Some(_) => "value",
        })
        .or_default() += 1;
        let same = match (&rust, node) {
            (Some(rust), Some(node)) => serde_json::from_str::<Value>(rust).unwrap() == serde_json::from_str::<Value>(node).unwrap() && rust == node,
            (rust, node) => rust == node,
        };
        if !same {
            diffs.entry(*oid).or_default().push(format!("{text:?}\n    node {node:?}\n    rust {rust:?}"));
        }
    }
    println!("{} cases, {seen:?}", cases.len());
    for (oid, list) in &diffs {
        println!("type {oid}: {} differences", list.len());
        for diff in list.iter().take(6) {
            println!("  {diff}");
        }
    }
    assert!(diffs.is_empty());
    assert!(seen["refused"] > 1_000 && seen["null"] > 10_000 && seen["value"] > 50_000, "{seen:?}");
}

/// Each byte sequence gives a value or an error, whatever the type.
#[test]
fn job34_postgres_texts_never_panic() {
    let mut state = 34u64;
    let mut below = |limit: usize| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % limit
    };
    let marks = b"0123456789-+:. ,(){}<>\"\\/TZBCxe\xc3\xa9\xf0\x9f\x98\x80\n\x00";
    for _ in 0..100_000 {
        let length = below(40);
        let bytes: Vec<u8> = (0..length).map(|_| marks[below(marks.len())]).collect();
        let text = String::from_utf8_lossy(&bytes);
        for oid in [16, 17, 20, 21, 23, 26, 114, 600, 700, 701, 718, 1082, 1114, 1184, 1186, 1700, 3802, 1001, 1007, 1115, 1187, 199] {
            let _ = decode_pg_text_value(oid, &text);
        }
    }
}
