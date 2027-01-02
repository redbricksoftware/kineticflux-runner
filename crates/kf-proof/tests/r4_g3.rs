//! R4 Group G3 replay proof test (9 flagship SaaS vendors, 62 actions).

#[test]
fn r4_g3_all_actions_match_recordings() {
    let summary = kf_proof::recording_replay::assert_group_matches_recordings("g3");
    assert_eq!(summary.steps, 62, "expected 62 G3 actions");
}
