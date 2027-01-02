//! R4 Group G5 replay proof test (11 Google Workspace & APIs vendors, 52 actions).

#[test]
fn r4_g5_all_actions_match_recordings() {
    // Matches `GOOGLE_ADS_DEVELOPER_TOKEN` set when recording G5 (single-threaded test).
    unsafe {
        std::env::set_var("GOOGLE_ADS_DEVELOPER_TOKEN", "invented-dev-token");
    }
    let summary = kf_proof::recording_replay::assert_group_matches_recordings("g5");
    assert_eq!(summary.steps, 52, "expected 52 G5 actions");
}
