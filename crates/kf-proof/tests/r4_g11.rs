//! R4 Group G11 replay proof test (11 vendors, 49 actions).

use kf_engine::repeat_safety::RepeatSafety;

#[test]
fn r4_g11_all_actions_match_recordings() {
    // Matches `ADROLL_CLIENT_ID` set when recording G11 (single-threaded test).
    unsafe {
        std::env::set_var("ADROLL_CLIENT_ID", "adroll_client_invented");
    }
    let summary = kf_proof::recording_replay::assert_group_matches_recordings("g11");
    assert_eq!(summary.steps, 49, "expected 49 G11 actions");
}

#[test]
fn r4_g11_static_repeat_safety_matches_node() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g11");
    let (mut checked, mut different) = (0usize, 0usize);
    for entry in std::fs::read_dir(dir).unwrap() {
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        let want = doc["repeatSafety"].as_str().unwrap();
        if want == "dynamic" || doc["kind"] == "TRIGGER" {
            continue;
        }
        checked += 1;
        let got = match kf_engine::connectors::registry::repeat_safety(
            doc["component"].as_str().unwrap(),
            &serde_json::json!({}),
        ) {
            RepeatSafety::ReadOnly => "read-only",
            RepeatSafety::Idempotent => "idempotent",
            RepeatSafety::IdempotentForMinutes => "idempotent-for-minutes",
            RepeatSafety::Unsafe => "unsafe",
        };
        if got != want {
            different += 1;
            println!(
                "REPEAT {} node={want} rust={got}",
                doc["component"].as_str().unwrap()
            );
        }
    }
    println!("REPEAT g11 checked={checked} different={different}");
    assert_eq!(different, 0, "G11 static repeatSafety had {different} mismatches");
}
