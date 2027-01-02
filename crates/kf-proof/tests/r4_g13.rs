use kf_engine::repeat_safety::RepeatSafety;
use kf_proof::recording_replay::assert_group_matches_recordings;

#[test]
fn r4_g13_all_actions_match_recordings() {
    let summary = assert_group_matches_recordings("g13");
    if std::env::var("KF_REPLAY_FILTER").ok().filter(|s| !s.is_empty()).is_none() {
        assert_eq!(summary.steps, 17, "G13 must have all 17 actions");
        assert_eq!(summary.cases, 248, "G13 must replay all 248 recorded cases");
    }
}

#[test]
fn r4_g13_static_repeat_safety() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g13");
    let (mut checked, mut bad) = (0, 0);
    for entry in std::fs::read_dir(dir).unwrap() {
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        let want = doc["repeatSafety"].as_str().unwrap();
        if want == "dynamic" || doc["kind"] == "TRIGGER" {
            continue;
        }
        checked += 1;
        let cid = doc["component"].as_str().unwrap();
        let got = match kf_engine::connectors::registry::repeat_safety(cid, &serde_json::json!({}))
        {
            RepeatSafety::ReadOnly => "read-only",
            RepeatSafety::Idempotent => "idempotent",
            RepeatSafety::IdempotentForMinutes => "idempotent-for-minutes",
            RepeatSafety::Unsafe => "unsafe",
        };
        if got != want {
            bad += 1;
            println!("REPEAT {cid} node={want} rust={got}");
        }
    }
    println!("REPEAT g13 checked={checked} different={bad}");
    assert_eq!(bad, 0, "r4_g13_static_repeat_safety had {bad} mismatches");
}
