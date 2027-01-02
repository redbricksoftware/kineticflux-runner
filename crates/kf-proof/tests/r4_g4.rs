//! R4 Group G4 replay proof test (Microsoft Dynamics 365, M365, Power BI — 28 actions).

#[test]
fn r4_g4_all_actions_match_recordings() {
    let summary = kf_proof::recording_replay::assert_group_matches_recordings("g4");
    assert_eq!(summary.steps, 28, "expected 28 G4 actions");
}
