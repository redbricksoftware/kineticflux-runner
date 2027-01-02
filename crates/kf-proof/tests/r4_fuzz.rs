//! Fuzz parity test for connector groups G2-G5 (and any additional group passed via `KF_FUZZ`).
//! Only run without internet:
//! `KF_FUZZ=<dir of r4-fuzz.mjs> sandbox-exec -f crates/kf-proof/tools/local-only.sb cargo test --offline -p kf-proof --test r4_fuzz -- --nocapture --test-threads=1`

use kf_engine::repeat_safety::RepeatSafety;

#[test]
fn fuzz() {
    let Ok(dir) = std::env::var("KF_FUZZ") else {
        println!("FUZZ skipped (KF_FUZZ not set)");
        return;
    };
    let s = kf_proof::recording_replay::replay_group_dir(std::path::Path::new(&dir));
    println!(
        "FUZZ dir={dir} steps={} cases={} clean={} diffs={}",
        s.steps,
        s.cases,
        s.unreadable_clean_errors.len(),
        s.diffs.len()
    );
    for d in &s.diffs {
        println!("DIFF {}", d.replace('\n', " "));
    }
    assert!(
        s.diffs.is_empty(),
        "r4_fuzz had {} diffs in {dir}",
        s.diffs.len()
    );
}

#[test]
fn static_repeat_safety() {
    let (mut n, mut bad) = (0, 0);
    for g in ["g2", "g3", "g4", "g5"] {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("recordings")
            .join(g);
        for f in std::fs::read_dir(dir).unwrap() {
            let d: serde_json::Value =
                serde_json::from_slice(&std::fs::read(f.unwrap().path()).unwrap()).unwrap();
            let want = d["repeatSafety"].as_str().unwrap();
            if want == "dynamic" || d["kind"] == "TRIGGER" {
                continue;
            }
            n += 1;
            let got = match kf_engine::connectors::registry::repeat_safety(
                d["component"].as_str().unwrap(),
                &serde_json::json!({}),
            ) {
                RepeatSafety::ReadOnly => "read-only",
                RepeatSafety::Idempotent => "idempotent",
                RepeatSafety::IdempotentForMinutes => "idempotent-for-minutes",
                RepeatSafety::Unsafe => "unsafe",
            };
            if got != want {
                bad += 1;
                println!("REPEAT {} node={want} rust={got}", d["component"]);
            }
        }
    }
    println!("REPEAT checked={n} different={bad}");
    assert_eq!(bad, 0, "static_repeat_safety had {bad} mismatches");
}
