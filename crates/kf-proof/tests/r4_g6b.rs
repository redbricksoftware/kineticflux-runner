use kf_proof::recording_replay::assert_group_matches_recordings;

#[test]
fn r4_g6b_all_actions_match_recordings() {
    let summary = assert_group_matches_recordings("g6b");
    if std::env::var("KF_REPLAY_FILTER").ok().filter(|s| !s.is_empty()).is_none() {
        assert_eq!(summary.steps, 54, "G6b must have all 54 actions");
        assert_eq!(summary.cases, 795, "G6b must replay all 795 recorded cases");
    }
}
