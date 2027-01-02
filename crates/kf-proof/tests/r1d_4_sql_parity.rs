use std::collections::HashMap;
use std::process::Command;

use kf_engine::repeat_safety::{
    changes_one_row, may_apply_in_part, repeat_safety_of_http_request, repeat_safety_of_sql,
    RepeatSafety,
};
use serde_json::Value;

#[test]
fn r1d_4_sql_and_http_parity_6000_cases_from_node() {
    let tool = format!(
        "{}/tools/sql-cases.mjs",
        env!("CARGO_MANIFEST_DIR")
    );
    let out = Command::new("node")
        .arg(&tool)
        .output()
        .expect("run tools/sql-cases.mjs");
    assert!(
        out.status.success(),
        "sql-cases.mjs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("parse sql-cases output");
    let name = |s: RepeatSafety| serde_json::to_value(s).unwrap();
    let (mut a, mut b, mut c, mut h, mut bad) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut samples = Vec::new();

    let sql_rows = v["sql"].as_array().unwrap();
    assert_eq!(sql_rows.len(), 6000);
    for r in sql_rows {
        let q = r[0].as_str().unwrap();
        let got = std::panic::catch_unwind(|| {
            (
                name(repeat_safety_of_sql(q)),
                may_apply_in_part(q),
                changes_one_row(q),
            )
        });
        let Ok(got) = got else {
            samples.push(format!("PANIC {q:?}"));
            bad += 1;
            continue;
        };
        if got.0 != r[1] {
            a += 1;
            if a <= 10 || got.0 == "read-only" {
                samples.push(format!("SAFETY node={} rust={} {q:?}", r[1], got.0));
            }
        }
        if got.1 != r[2] {
            b += 1;
            if b <= 10 {
                samples.push(format!("PART node={} rust={} {q:?}", r[2], got.1));
            }
        }
        if got.2 != r[3] {
            c += 1;
            if c <= 10 {
                samples.push(format!("ONEROW node={} rust={} {q:?}", r[3], got.2));
            }
        }
    }

    let http_rows = v["http"].as_array().unwrap();
    assert_eq!(http_rows.len(), 600);
    for r in http_rows {
        let hd: HashMap<String, String> = serde_json::from_value(r[2].clone()).unwrap();
        let g = name(repeat_safety_of_http_request(
            r[0].as_str().unwrap(),
            r[1].as_str().unwrap(),
            &hd,
        ));
        if g != r[3] {
            h += 1;
            if h <= 10 {
                samples.push(format!("HTTP node={} rust={g} {r}", r[3]));
            }
        }
    }

    assert!(
        a == 0 && b == 0 && c == 0 && h == 0 && bad == 0,
        "R1d.4 diffs: safety={a} part={b} onerow={c} http={h} panics={bad} of {}\n{}",
        sql_rows.len(),
        samples.join("\n")
    );
}

#[test]
fn r1d_4_unicode_letter_and_whitespace_regressions() {
    // Kelvin sign U+212A must NOT trigger Unicode \b or case-fold to 'k' for writing words or keywords.
    assert_eq!(
        repeat_safety_of_sql("SELECT 1 FROM idselect\u{212a}delete FROM t"),
        RepeatSafety::Unsafe,
        "non-ASCII Kelvin sign must not act as word boundary before 'delete'"
    );
    // Long s U+017F must NOT case-fold to 's' under JS /i.
    assert_eq!(
        repeat_safety_of_sql("\u{017f}elect 1"),
        RepeatSafety::Unsafe,
        "long s U+017F must not match ASCII 'select'"
    );
    // Dotted capital I U+0130 must NOT case-fold to 'i' under JS /i.
    assert_eq!(
        repeat_safety_of_sql("SELECT 1 FROM t \u{0130}nto"),
        RepeatSafety::ReadOnly,
        "Turkish dotted I U+0130 must not match ASCII 'into'"
    );
    // Unicode whitespace (\u{00a0}, \u{2003}, \u{feff}) matches JS \s.
    assert_eq!(
        repeat_safety_of_sql("select\u{00a0}a\u{2003}from\u{feff}t"),
        RepeatSafety::ReadOnly
    );
    assert_eq!(
        repeat_safety_of_sql("select\u{00a0}1\u{00a0}into\u{00a0}t"),
        RepeatSafety::Unsafe
    );
}
