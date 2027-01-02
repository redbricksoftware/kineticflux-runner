//! R4 Group G8 replay proof test (15 vendors, 71 actions).

#[test]
fn r4_g8_all_actions_match_recordings() {
    let summary = kf_proof::recording_replay::assert_group_matches_recordings("g8");
    assert_eq!(summary.steps, 71, "expected 71 G8 actions");
}
